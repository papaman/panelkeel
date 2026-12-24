//! What the certificates part keeps in files of its own, and what it asks OpenSSL.

use crate::{record, sites};
use panelkeel_places::here;
use panelkeel_proto::ssl::Item;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// Private keys, requests and certificates that belong to no account.
pub const FOLDERS: [(Item, &str); 3] = [(Item::Key, "keys"), (Item::Request, "csrs"), (Item::Certificate, "crts")];
/// One file for each try to get a certificate.
pub const LOGS: &str = "logs";
/// One file for each certificate that waits for its installation.
pub const QUEUE: &str = "queue";

/// A file in one of these folders.
#[derive(Debug, Clone, PartialEq)]
pub struct Kept {
    pub name: String,
    pub changed: i64,
    pub text: String,
}

pub fn good_name(name: &str) -> bool {
    !name.starts_with('.')
        && (1..=200).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-:".contains(&b))
}

pub fn list(folder: &str) -> io::Result<Vec<Kept>> {
    let files = match fs::read_dir(sites::system_path(folder)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
        files => files?,
    };
    let mut all = vec![];
    for file in files {
        let file = file?;
        let Some(name) = file.file_name().to_str().filter(|n| good_name(n)).map(str::to_owned) else { continue };
        // One that another writer is just replacing.
        if name.ends_with(".new") {
            continue;
        }
        let changed = file.metadata()?.modified()?.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        all.push(Kept { name, changed: changed as i64, text: fs::read_to_string(file.path())? });
    }
    all.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(all)
}

pub fn path(folder: &str, name: &str) -> io::Result<PathBuf> {
    // Checked by the callers too: this is the last place before the disk.
    if !good_name(name) {
        return Err(io::Error::other("this is not a name for a file"));
    }
    Ok(sites::system_path(folder).join(name))
}

/// The authorities that the system trusts.
pub fn authorities() -> Vec<Vec<u8>> {
    let text = fs::read(here().authorities).unwrap_or_default();
    let all = pem::parse_many(text).unwrap_or_default();
    all.into_iter().map(pem::Pem::into_contents).collect()
}

/// OpenSSL with this text on its standard input, so that no key is in a list of arguments.
fn openssl(args: &[&str], input: &str) -> io::Result<String> {
    let note = record::Command::new("openssl", args);
    let mut child = Command::new("openssl")
        .args(args)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut pipe) = child.stdin.take() {
        pipe.write_all(input.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    note.tool(out.status.success(), "");
    if !out.status.success() {
        return Err(io::Error::other("OpenSSL refused it"));
    }
    String::from_utf8(out.stdout).map_err(io::Error::other)
}

pub fn explain(item: Item, text: &str) -> io::Result<String> {
    let kind = match item {
        Item::Key => "pkey",
        Item::Request => "req",
        Item::Certificate => "x509",
    };
    openssl(&[kind, "-noout", "-text"], text)
}

pub fn lock_key(key: &str, passphrase: &str) -> io::Result<String> {
    // In a file of root, because standard input has the key.
    let file = sites::system_path("passphrase");
    sites::put_private(&file, passphrase)?;
    let from = format!("file:{}", file.display());
    let locked = openssl(&["pkcs8", "-topk8", "-v2", "aes-256-cbc", "-passout", &from], key);
    fs::remove_file(&file)?;
    locked
}

/// What the tests' system does instead of OpenSSL.
pub fn fake_explain(item: Item) -> String {
    match item {
        Item::Key => "Private-Key: (2048 bit)\n",
        Item::Request => "Certificate Request:\n",
        Item::Certificate => "Certificate:\n",
    }
    .into()
}
