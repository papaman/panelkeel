//! SSH keys in `~/.ssh`. No passphrase is ever an argument of a program, as it
//! would be with `ssh-keygen`.

use crate::{Home, Last, Outside, Result, Spot};
use panelkeel_proto::Secret;
use panelkeel_proto::files::{Reply as AnyReply, keys::*};
use ssh_key::authorized_keys::Entry;
use ssh_key::private::{KeypairData, RsaKeypair};
use ssh_key::{HashAlg, LineEnding, PrivateKey, PublicKey, getrandom::SysRng, rand_core::UnwrapErr};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

const DIR: &str = ".ssh";
const ACCESS: &str = ".ssh/authorized_keys";
/// Files of `~/.ssh` that are something else, and that the SSH server or its programs obey.
const RESERVED: &[&str] =
    &["authorized_keys", "authorized_keys2", "config", "environment", "known_hosts", "rc", "identity"];
const MOST: u64 = 1 << 20;
/// OpenSSH still accepts 1024, which is not safe any more.
const BITS: std::ops::RangeInclusive<usize> = 2048..=4096;

fn check_name(name: &str) -> Result<()> {
    let good = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    if name.is_empty() || name.len() > 200 || name.starts_with('.') || !name.chars().all(good) {
        return Err("A key's name has letters, numbers and - _ . and does not begin with a dot.".into());
    }
    if RESERVED.contains(&name.trim_end_matches(".pub")) {
        return Err(format!("“{name}” is reserved for SSH itself."));
    }
    Ok(())
}

fn is_private(text: &str) -> bool {
    text.lines().next().is_some_and(|l| l.starts_with("-----BEGIN ") && l.trim_end().ends_with("PRIVATE KEY-----"))
}

fn no(_: ssh_key::Error) -> String {
    "The key was not made.".into()
}

impl Home {
    fn key_spot(&self, name: &str) -> Result<Spot> {
        check_name(name)?;
        self.find(&format!("/{DIR}/{name}"), Last::Follow, Outside::Under)
    }

    fn key_text(&self, spot: &Spot) -> Option<String> {
        String::from_utf8(self.head(spot, MOST).ok()?.1).ok()
    }

    fn is_there(&self, spot: &Spot) -> bool {
        fs::symlink_metadata(self.at(spot)).is_ok()
    }

    fn write_key(&self, spot: &Spot, mode: u32, text: &str) -> Result<()> {
        let dir = self.find(&format!("/{DIR}"), Last::Follow, Outside::Under)?;
        match fs::DirBuilder::new().mode(0o700).create(self.at(&dir)) {
            Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(self.problem(&dir, &e)),
            _ => {}
        }
        self.put(spot, mode, |f| f.write_all(text.as_bytes()).map_err(|e| self.problem(spot, &e)))
    }

    fn access(&self) -> Result<(Spot, Vec<String>)> {
        let spot = self.find(&format!("/{ACCESS}"), Last::Follow, Outside::Under)?;
        if !self.is_there(&spot) {
            return Ok((spot, vec![]));
        }
        let (_, bytes) = self.head(&spot, MOST + 1)?;
        let text = String::from_utf8(bytes).ok().filter(|t| t.len() as u64 <= MOST);
        let text = text.ok_or(format!("“{}” cannot be read.", self.show(&spot)))?;
        Ok((spot, text.lines().map(str::to_owned).collect()))
    }

    fn keys(&self, public: bool) -> Result<Vec<Key>> {
        let dir = self.find(&format!("/{DIR}"), Last::Follow, Outside::Under)?;
        let items = match fs::read_dir(self.at(&dir)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            items => items.map_err(|e| self.problem(&dir, &e))?,
        };
        let (_, access) = self.access()?;
        let access: Vec<Entry> = access.iter().filter_map(|l| l.trim().parse().ok()).collect();
        let mut out = Vec::new();
        for item in items.flatten() {
            let Ok(name) = item.file_name().into_string() else { continue };
            let Ok(spot) = self.key_spot(&name) else { continue };
            let Some(text) = self.key_text(&spot) else { continue };
            let key = PublicKey::from_openssh(text.trim()).ok().filter(|_| name.ends_with(".pub"));
            if if public { key.is_none() } else { !is_private(&text) } {
                continue;
            }
            let Ok(m) = fs::metadata(self.at(&spot)) else { continue };
            let entry = key.and_then(|k| access.iter().find(|e| e.public_key().key_data() == k.key_data()));
            out.push(Key {
                path: self.show(&spot),
                mtime: m.mtime(),
                ctime: m.ctime(),
                has_public: !public && self.is_there(&self.key_spot(&format!("{name}.pub"))?),
                access: entry.map(|e| e.config_opts().as_str().to_owned()),
                file: name,
            });
        }
        out.sort_by(|a, b| a.file.cmp(&b.file));
        Ok(out)
    }

    fn store_pair(&self, name: &str, key: &PublicKey, text: &str) -> Result<Reply> {
        let (private, public) = (self.key_spot(name)?, self.key_spot(&format!("{name}.pub"))?);
        self.write_key(&private, 0o600, text)?;
        let line = key.to_openssh().map_err(no)?;
        self.write_key(&public, 0o644, &format!("{line}\n"))?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        Ok(Reply::Made { name: name.into(), path: self.show(&private), fingerprint })
    }

    fn make_key(&self, name: &str, bits: usize, comment: &str, passphrase: Option<Secret>) -> Result<Reply> {
        if name.ends_with(".pub") {
            return Err("The name is for the private key, so it cannot end in .pub.".into());
        }
        if !BITS.contains(&bits) {
            return Err(format!("The key must have {} to {} bits.", BITS.start(), BITS.end()));
        }
        if comment.len() > 200 || comment.chars().any(char::is_control) {
            return Err("The comment must be one line with up to 200 characters.".into());
        }
        if passphrase.as_ref().is_some_and(|p| p.0.chars().count() < 5) {
            return Err("The passphrase must have at least 5 characters.".into());
        }
        // Documented: the old key gets the time added to its name.
        let now = std::time::SystemTime::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
        for end in ["", ".pub"] {
            let (old, aside) = (self.key_spot(&format!("{name}{end}"))?, self.key_spot(&format!("{name}.{now}{end}"))?);
            if self.is_there(&old) {
                crate::rename_new(&self.at(&old), &self.at(&aside)).map_err(|e| self.problem(&old, &e))?;
            }
        }
        let pair = RsaKeypair::random(&mut UnwrapErr(SysRng), bits).map_err(no)?;
        let mut key = PrivateKey::new(KeypairData::from(pair), comment).map_err(no)?;
        // An encrypted key hides its comment.
        let public = key.public_key().clone();
        if let Some(passphrase) = passphrase {
            key = key.encrypt(&mut SysRng, passphrase.0).map_err(no)?;
        }
        let text = key.to_openssh(LineEnding::LF).map_err(no)?;
        self.store_pair(name, &public, &text)
    }

    fn import_key(&self, name: Option<String>, key: &str, passphrase: Option<Secret>) -> Result<Reply> {
        // Forms send other line ends.
        let text = key.trim().replace("\r\n", "\n") + "\n";
        let name = name.unwrap_or_else(|| "imported".into());
        let name = name.trim_end_matches(".pub").to_owned();
        let private = is_private(&text);
        for file in [name.clone(), format!("{name}.pub")] {
            if self.is_there(&self.key_spot(&file)?) {
                return Err(format!("There is already a key with the name “{file}”."));
            }
        }
        if !private {
            if text.trim().contains('\n') {
                return Err("This is not an SSH key.".into());
            }
            PublicKey::from_openssh(text.trim()).map_err(|_| "This is not an SSH key.".to_owned())?;
            let file = format!("{name}.pub");
            self.write_key(&self.key_spot(&file)?, 0o644, &text)?;
            return Ok(Reply::Done { name: file });
        }
        if !text.starts_with("-----BEGIN OPENSSH ") {
            return Err(
                "This private key has an older format. Convert it first, on your computer: ssh-keygen -p -f FILE"
                    .into(),
            );
        }
        let key = PrivateKey::from_openssh(&text).map_err(|_| "The private key is damaged.".to_owned())?;
        if let Some(passphrase) = passphrase
            && key.is_encrypted()
        {
            key.decrypt(passphrase.0).map_err(|_| "The passphrase does not open this key.".to_owned())?;
        }
        self.store_pair(&name, key.public_key(), &text)?;
        Ok(Reply::Done { name })
    }

    /// Adds the key to `authorized_keys` or takes it out. Leaves all other lines alone.
    fn authorize(&self, name: &str, on: bool) -> Result<Reply> {
        let file = if name.ends_with(".pub") { name.to_owned() } else { format!("{name}.pub") };
        let spot = self.key_spot(&file)?;
        let key = self.key_text(&spot).and_then(|t| PublicKey::from_openssh(t.trim()).ok());
        let key = key.ok_or(format!("There is no public key “{file}”."))?;
        let (access, mut lines) = self.access()?;
        let is_it = |l: &String| l.trim().parse::<Entry>().is_ok_and(|e| e.public_key().key_data() == key.key_data());
        let there = lines.iter().any(is_it);
        if there != on {
            if on {
                lines.push(key.to_openssh().map_err(no)?);
            } else {
                lines.retain(|l| !is_it(l));
            }
            let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
            self.write_key(&access, 0o600, &text)?;
        }
        Ok(Reply::Done { name: file })
    }

    pub(crate) fn work_on_keys(&self, work: Work) -> Result<AnyReply> {
        Ok(AnyReply::Key(match work {
            Work::List { public } => Reply::Keys(self.keys(public)?),
            // Documented: a key that does not exist is not an error.
            Work::Fetch { name } => {
                let text = self.key_text(&self.key_spot(&name)?);
                let is_key = |t: &String| is_private(t) || PublicKey::from_openssh(t.trim()).is_ok();
                Reply::Text(text.filter(is_key).map(Secret))
            }
            Work::Delete { name, keep_access } => {
                let spot = self.key_spot(&name)?;
                if !self.is_there(&spot) {
                    return Err(format!("There is no key “{name}”."));
                }
                if name.ends_with(".pub") && !keep_access && self.key_text(&spot).is_some() {
                    // A damaged key opens nothing, so there is nothing to take away.
                    let _ = PublicKey::from_openssh(self.key_text(&spot).unwrap_or_default().trim())
                        .is_ok()
                        .then(|| self.authorize(&name, false))
                        .transpose()?;
                }
                fs::remove_file(self.at(&spot)).map_err(|e| self.problem(&spot, &e))?;
                Reply::Deleted { path: self.show(&spot) }
            }
            Work::Make { name, bits, comment, passphrase } => self.make_key(&name, bits, &comment, passphrase)?,
            Work::Import { name, key, passphrase } => self.import_key(name, &key.0, passphrase)?,
            Work::Authorize { name, on } => self.authorize(&name, on)?,
        }))
    }
}
