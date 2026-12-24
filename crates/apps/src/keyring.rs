//! The customer's own keys, with the programs that everybody uses for them:
//! gpg, ssh-keyscan and ssh-keygen.

use crate::work::{Done, Out, say};
use panelkeel_proto::Secret;
use panelkeel_proto::keyring::{Found, Key, Trust, Work};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

/// Much more than any key.
const MOST_OUTPUT: u64 = 1 << 20;
const MOST_KEYS: usize = 1000;
/// Tenths of a second. A large key takes up to a minute.
const PATIENCE: u32 = 900;

/// Two gpg at once disturb each other: both make the first keyring, and one stops the agent of the other.
fn alone(home: &Path) -> Done<File> {
    let place = File::open(home).map_err(say("open the home directory"))?;
    for _ in 0..PATIENCE {
        match place.try_lock() {
            Ok(()) => return Ok(place),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(100)),
            Err(TryLockError::Error(e)) => return Err(say("wait for other work with keys")(e)),
        }
    }
    Err("Other work with your keys is not finished yet. Try again in a minute.".into())
}

pub fn run(out: &Out, work: Work) -> Done<Found> {
    let _alone = alone(&out.home)?;
    match work {
        Work::List { secret } => list(secret, "").map(Found::Keys),
        Work::Make { name, email, comment, passphrase, bits, expires } => {
            let with_agent = || {
                let comment = if comment.is_empty() { String::new() } else { format!("Name-Comment: {comment}\n") };
                let end = match expires {
                    // gpg wants the seconds from now on.
                    Some(at) => format!("seconds={}", (at - now()).max(1)),
                    None => "0".into(),
                };
                let text = format!(
                    "Key-Type: RSA\nKey-Length: {bits}\nKey-Usage: sign,cert\nSubkey-Type: RSA\nSubkey-Length: {bits}\n\
                     Subkey-Usage: encrypt\nName-Real: {name}\n{comment}Name-Email: {email}\nExpire-Date: {end}\n\
                     Passphrase: {}\n%commit\n",
                    passphrase.0
                );
                gpg(&["--generate-key"], &text)
            };
            finished(with_agent(), "The key could not be made").map(|_| Found::Done)
        }
        Work::Export { id, secret, passphrase } => {
            let what = if secret { "--export-secret-keys" } else { "--export" };
            let args = ["--pinentry-mode", "loopback", "--passphrase-fd", "0", "--armor", what, "--", &id];
            let answer = gpg(&args, &format!("{}\n", passphrase.0))?;
            if answer.text.is_empty() && list(secret, &id)?.is_empty() {
                return Err(MISSING.into());
            }
            if answer.text.is_empty() {
                return Err("The key could not be read. Is the passphrase right?".into());
            }
            Ok(Found::Text(Secret(answer.text)))
        }
        Work::Import { key } => {
            let answer = gpg(&["--status-fd", "1", "--import"], &key.0)?;
            let id = answer.text.lines().find_map(|l| {
                let print = l.strip_prefix("[GNUPG:] IMPORT_OK ")?.split(' ').nth(1)?;
                print.get(print.len().checked_sub(16)?..)
            });
            match id {
                Some(id) => Ok(Found::Text(Secret(id.into()))),
                None => Err(answer.failure("There is no key that can be imported in this text")),
            }
        }
        Work::Delete { id } => {
            let prints = fingerprints(&id)?;
            if prints.is_empty() {
                return Err(MISSING.into());
            }
            for print in prints {
                finished(
                    gpg(&["--yes", "--delete-secret-and-public-key", "--", &print], ""),
                    "The key could not be deleted",
                )?;
            }
            Ok(Found::Done)
        }
        Work::CheckHost { host, port } => {
            let now = scan(&host, port)?;
            let trust = compare(&now, &known(&out.home, &host, port)?);
            Ok(Found::Host { trust, lines: now })
        }
        Work::AddHost { host, port, replace } => {
            let now = scan(&host, port)?;
            let before = known(&out.home, &host, port)?;
            let trust = compare(&now, &before);
            if replace {
                forget(&out.home, &host, port)?;
            } else if trust == Trust::Changed {
                return Err(
                    "The server shows other keys than those that are known. If that is right, update it.".into()
                );
            }
            let old = |l: &&String| !replace && before.iter().any(|b| key_of(b) == key_of(l));
            let new: String = now.iter().filter(|l| !old(l)).map(|l| format!("{l}\n")).collect();
            add(&out.home, &new).map_err(say("write the file of known servers"))?;
            Ok(Found::Host { trust, lines: now })
        }
        Work::ForgetHost { host, port } => {
            if known(&out.home, &host, port)?.is_empty() {
                return Err("The server is not known.".into());
            }
            forget(&out.home, &host, port).map(|()| Found::Done)
        }
    }
}

const MISSING: &str = "There is no key with this id.";

fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

struct Answer {
    good: bool,
    text: String,
    errors: String,
}

impl Answer {
    /// The last thing that the program said, which is the reason most of the time.
    fn failure(&self, what: &str) -> String {
        let why = self.errors.lines().rev().map(|l| l.trim_start_matches("gpg: ").trim()).find(|l| !l.is_empty());
        why.map_or_else(|| format!("{what}."), |why| format!("{what}: {why}"))
    }
}

fn finished(answer: Done<Answer>, what: &str) -> Done<Answer> {
    answer.and_then(|a| if a.good { Ok(a) } else { Err(a.failure(what)) })
}

fn read(from: Option<impl Read>) -> String {
    let mut bytes = Vec::new();
    if let Some(mut from) = from {
        let _ = from.by_ref().take(MOST_OUTPUT).read_to_end(&mut bytes);
        // The rest too, so that the program can end.
        let _ = io::copy(&mut from, &mut io::sink());
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn ask(command: &mut Command, input: &str) -> Done<Answer> {
    let name = command.get_program().to_string_lossy().into_owned();
    let mut start = || -> io::Result<Answer> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("LC_ALL", "C.UTF-8")
            .spawn()?;
        let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
        // All three at once, because a full pipe would stop the program.
        let (text, errors) = std::thread::scope(|s| {
            s.spawn(move || stdin.map(|mut i| i.write_all(input.as_bytes())));
            let errors = s.spawn(move || read(stderr));
            (read(stdout), errors.join().unwrap_or_default())
        });
        Ok(Answer { good: child.wait()?.success(), text, errors })
    };
    start().map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => format!("This server does not have {name}."),
        _ => format!("{name} could not be started: {e}."),
    })
}

fn gpg(args: &[&str], input: &str) -> Done<Answer> {
    let answer =
        ask(Command::new("/usr/bin/gpg").args(["--batch", "--no-tty", "--no-auto-check-trustdb"]).args(args), input);
    // It keeps passphrases in memory, and would stay for ever.
    let _ = Command::new("/usr/bin/gpgconf")
        .args(["--kill", "gpg-agent"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    answer
}

/// Undoes how gpg writes special characters in lists.
fn plain(text: &str) -> String {
    let mut out = Vec::new();
    let mut rest = text.as_bytes();
    while let Some((first, after)) = rest.split_first() {
        let code = (*first == b'\\').then(|| after.strip_prefix(b"x")).flatten().and_then(|h| h.get(..2));
        let code = code.and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match code {
            Some(byte) => (out.push(byte), rest = &after[3..]).1,
            None => (out.push(*first), rest = after).1,
        }
    }
    String::from_utf8_lossy(&out).chars().filter(|c| !c.is_control()).collect()
}

fn keys(text: &str) -> Vec<Key> {
    let mut all: Vec<Key> = Vec::new();
    for line in text.lines() {
        let field: Vec<&str> = line.split(':').collect();
        let at = |n: usize| field.get(n).copied().unwrap_or_default();
        match at(0) {
            "pub" | "sec" => all.push(Key {
                id: at(4).into(),
                algorithm: match at(3) {
                    "1" | "2" | "3" => "RSA".into(),
                    "17" => "DSA".into(),
                    "16" | "20" => "ELG".into(),
                    "18" => "ECDH".into(),
                    "19" => "ECDSA".into(),
                    "22" => "EDDSA".into(),
                    other => other.into(),
                },
                bits: at(2).parse().unwrap_or(0),
                created: at(5).parse().unwrap_or(0),
                expires: at(6).parse().ok(),
                owner: String::new(),
            }),
            // The first is the main one.
            "uid" => {
                if let Some(key) = all.last_mut().filter(|k| k.owner.is_empty()) {
                    key.owner = plain(at(9));
                }
            }
            _ => {}
        }
    }
    all.truncate(MOST_KEYS);
    all
}

fn listed(secret: bool, id: &str) -> Done<String> {
    let mut args =
        vec!["--with-colons", "--fixed-list-mode", if secret { "--list-secret-keys" } else { "--list-keys" }];
    if !id.is_empty() {
        args.extend(["--", id]);
    }
    let answer = gpg(&args, "")?;
    // Without a match it fails, and says nothing on its output.
    if answer.good || !id.is_empty() { Ok(answer.text) } else { Err(answer.failure("The keys could not be listed")) }
}

fn list(secret: bool, id: &str) -> Done<Vec<Key>> {
    listed(secret, id).map(|text| keys(&text))
}

/// Those of whole keys, and not of their parts.
fn fingerprints(id: &str) -> Done<Vec<String>> {
    let text = listed(false, id)?;
    let mut all = Vec::new();
    let mut whole = false;
    for line in text.lines() {
        let kind = line.split(':').next();
        if kind == Some("fpr") && whole {
            all.extend(line.split(':').nth(9).map(ToOwned::to_owned));
        }
        whole = kind == Some("pub");
    }
    Ok(all)
}

/// How the file names a server.
fn named(host: &str, port: u16) -> String {
    if port == 22 { host.into() } else { format!("[{host}]:{port}") }
}

/// The keys that a server shows, each as a line for the file.
fn scan(host: &str, port: u16) -> Done<Vec<String>> {
    let port = port.to_string();
    let answer = ask(Command::new("/usr/bin/ssh-keyscan").args(["-T", "10", "-p", &port, "--", host]), "")?;
    let mut lines: Vec<String> =
        answer.text.lines().filter(|l| !l.starts_with('#') && key_of(l).is_some()).map(ToOwned::to_owned).collect();
    lines.sort();
    if lines.is_empty() {
        return Err(format!("There is no SSH server at {host}, port {port}, or it does not answer."));
    }
    Ok(lines)
}

/// Algorithm and key.
fn key_of(line: &str) -> Option<(&str, &str)> {
    let mut words = line.split(' ').skip(1);
    Some((words.next()?, words.next()?))
}

fn compare(now: &[String], known: &[String]) -> Trust {
    let known: Vec<_> = known.iter().filter_map(|l| key_of(l)).collect();
    let now: Vec<_> = now.iter().filter_map(|l| key_of(l)).collect();
    if now.iter().any(|(kind, key)| known.iter().any(|(k, _)| k == kind) && !known.contains(&(*kind, *key))) {
        Trust::Changed
    } else if now.iter().any(|key| known.contains(key)) {
        Trust::Known
    } else {
        Trust::New
    }
}

const KNOWN: &str = ".ssh/known_hosts";

/// The lines for one server. The names in the file may be hidden, so ssh-keygen looks for them.
fn known(home: &Path, host: &str, port: u16) -> Done<Vec<String>> {
    let file = home.join(KNOWN);
    if !file.is_file() {
        return Ok(Vec::new());
    }
    let answer = ask(Command::new("/usr/bin/ssh-keygen").arg("-f").arg(&file).args(["-F", &named(host, port)]), "")?;
    Ok(answer.text.lines().filter(|l| !l.starts_with(['#', '@'])).map(ToOwned::to_owned).collect())
}

fn forget(home: &Path, host: &str, port: u16) -> Done {
    let (file, copy) = (home.join(KNOWN), home.join(format!("{KNOWN}.old")));
    if !file.is_file() {
        return Ok(());
    }
    let kept = copy.exists();
    let answer = ask(Command::new("/usr/bin/ssh-keygen").arg("-f").arg(&file).args(["-R", &named(host, port)]), "");
    if !kept {
        let _ = fs::remove_file(copy);
    }
    finished(answer, "The server could not be forgotten").map(|_| ())
}

fn add(home: &Path, lines: &str) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(home.join(".ssh"))?;
    let mut file = OpenOptions::new().create(true).append(true).read(true).mode(0o600).open(home.join(KNOWN))?;
    // Somebody's editor may have left out the last line break.
    let old = fs::read(home.join(KNOWN))?;
    let gap = if old.is_empty() || old.ends_with(b"\n") { "" } else { "\n" };
    file.write_all(format!("{gap}{lines}").as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_of_keys_are_understood() {
        let text = "tru::1:1:0:3:1:5\npub:u:2048:1:C801294347601B8F:1559238435:1590774435::u:::scESC:::\n\
                    fpr:::::::::0000C801294347601B8F:\nuid:u::::1::HASH::bender (a\\x3ab) <b@example.com>::\n\
                    uid:u::::1::HASH::second::\nsub:u:2048:1:AAAA:1:::::e:\nsec:u:255:22:BBBB:5:::u:::sc:\n";
        let all = keys(text);
        assert_eq!(all.len(), 2);
        assert_eq!((all[0].owner.as_str(), all[0].bits), ("bender (a:b) <b@example.com>", 2048));
        assert_eq!((all[0].expires, all[1].expires), (Some(1_590_774_435), None));
        assert_eq!(all[1].algorithm, "EDDSA");
    }

    #[test]
    fn a_changed_key_is_never_known() {
        let lines = |all: &[&str]| all.iter().map(ToString::to_string).collect::<Vec<_>>();
        let known = lines(&["h ssh-rsa A", "h ssh-ed25519 B"]);
        for (now, trust) in [
            (vec!["h ssh-rsa A"], Trust::Known),
            (vec!["h ssh-rsa A", "h ssh-ed25519 X"], Trust::Changed),
            (vec!["h ssh-rsa X"], Trust::Changed),
            (vec!["h ecdsa C"], Trust::New),
        ] {
            assert_eq!(compare(&lines(&now), &known), trust, "{now:?}");
        }
        assert_eq!(compare(&known, &[]), Trust::New);
    }
}
