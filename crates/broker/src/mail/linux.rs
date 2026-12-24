//! The mail part's work on the system: mailboxes, Exim's queue and tests, and
//! Dovecot's own command.

use super::files::{self, DIR, Files};
use super::sni;
use crate::record;
use crate::system::{Linux, MIN_UID};
use panelkeel_places::here;
use panelkeel_proto::mail::{ARCHIVES, Folder, FolderStatus, Queued, SpamTest, Usage};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// Whose processes do the work.
#[derive(Debug, Clone, PartialEq)]
pub struct Owner {
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
}

/// Deletes folders of an archive: domain, kind of mail, and the first day that stays.
pub type ArchiveCleaner = Box<dyn Fn(&Owner, &str, &str, &str) -> io::Result<()> + Send>;

pub trait System {
    /// The name of this mail server. None: mail is not set up here.
    fn mail_host(&self) -> Option<String>;
    /// What the mail server shows for its own name. Empty if it cannot be read.
    fn mail_server_certificate(&self) -> String;
    fn publish_mail(&mut self, old: &Files, new: &Files) -> io::Result<()>;
    /// Makes Dovecot read its configuration again.
    fn reload_mail(&mut self) -> io::Result<()>;
    /// A place that remembers who got automatic answers. `false` removes it.
    fn remember_answers(&mut self, owner: &Owner, keep: bool) -> io::Result<()>;
    /// Sizes of folders below the home directory, by address.
    fn mail_usage(&self, owner: &Owner, dirs: Vec<(String, String)>) -> Vec<Usage>;
    /// Deletes one mailbox's folder, which is named from the home directory.
    fn remove_mail(&mut self, owner: &Owner, dir: &str) -> io::Result<()>;
    /// The folder for all of the account's mail. Dovecot gives new folders in it the same permissions.
    fn make_mail_folder(&mut self, owner: &Owner) -> io::Result<()>;
    /// How much was changed, and how much belongs to another user.
    fn repair_mail(&mut self, owner: &Owner) -> io::Result<(u64, u64)>;
    /// Runs a filter over a message without delivering it: the result, and how it came about.
    fn try_filter(&mut self, text: &str, message: &str) -> io::Result<Result<(String, String), String>>;
    fn queue(&self) -> io::Result<Vec<Queued>>;
    /// Lets frozen messages go on, or deletes them.
    fn release_mail(&mut self, ids: &[String], delete: bool) -> io::Result<()>;
    fn folders(&self, login: &str) -> io::Result<Vec<FolderStatus>>;
    /// `Err` inside: Dovecot does not accept the search.
    fn expunge(&mut self, login: &str, folder: &Folder, query: &[String]) -> io::Result<Result<(), String>>;
    fn end_mail_sessions(&mut self, logins: &[String]) -> io::Result<()>;
    /// Works without the panel's lock, because many messages take their time.
    fn archive_cleaner(&self) -> ArchiveCleaner;
    fn spam_tests(&self) -> io::Result<Vec<SpamTest>>;
    /// Puts a message in the queue as the account, so that its limits apply.
    fn send_mail(&mut self, owner: &Owner, to: &str, message: &str) -> io::Result<()>;
}

pub(super) fn capture(command: &mut Command, input: &str) -> io::Result<Output> {
    let args: Vec<_> = command.get_args().collect();
    let note = record::Command::new(&command.get_program().to_string_lossy(), &args);
    let mut child = command
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut pipe = child.stdin.take();
    let input = input.as_bytes().to_vec();
    // Beside the reading, because a program can fill one pipe before it empties the other.
    let writer = std::thread::spawn(move || pipe.as_mut().map(|p| p.write_all(&input)));
    let out = child.wait_with_output()?;
    let _ = writer.join();
    // Not a problem of its own: the caller knows which failures are harmless.
    note.tool(out.status.success(), &String::from_utf8_lossy(&out.stderr));
    Ok(out)
}

fn failed(what: &str, out: &Output) -> io::Error {
    io::Error::other(format!("{what} failed ({}): {}", out.status, String::from_utf8_lossy(&out.stderr).trim()))
}

fn checked(what: &str, command: &mut Command, input: &str) -> io::Result<String> {
    let out = capture(command, input)?;
    if out.status.success() { Ok(String::from_utf8_lossy(&out.stdout).into_owned()) } else { Err(failed(what, &out)) }
}

/// A command that runs as the account and not as root.
fn as_account(owner: &Owner, program: &str) -> io::Result<Command> {
    if owner.uid < MIN_UID || owner.gid < MIN_UID {
        return Err(io::Error::other("this is not an account's user id"));
    }
    let mut c = Command::new(program);
    c.current_dir(&owner.home).uid(owner.uid).gid(owner.gid);
    Ok(c)
}

/// Exim's own user may ask it for tests. Nothing else could go wrong as root, but nothing needs root either.
fn exim_test(file: &Path, debug: bool) -> Command {
    let mut c = Command::new("setpriv");
    let user = here().exim_user;
    c.args([&format!("--reuid={user}"), &format!("--regid={user}"), "--clear-groups", here().exim]).current_dir("/");
    if debug {
        c.arg("-d-all+filter");
    }
    // As a system filter: Exim's test of a user's filter knows no "fail", while our configuration allows it.
    c.arg("-bF").arg(file).args(["-f", "sender@example.com"]);
    c
}

impl System for Linux {
    fn mail_host(&self) -> Option<String> {
        let name = fs::read_to_string(Path::new(DIR).join("hostname")).ok()?;
        Some(name.trim().to_owned()).filter(|n| !n.is_empty())
    }

    fn mail_server_certificate(&self) -> String {
        fs::read_to_string(Path::new(DIR).join("tls.crt")).unwrap_or_default()
    }

    fn publish_mail(&mut self, old: &Files, new: &Files) -> io::Result<()> {
        files::write(old, new)?;
        if !sni::changed(old, new) {
            return Ok(());
        }
        let done = if old.is_empty() { sni::sweep(new) } else { Ok(()) };
        let Err(e) = done.and_then(|()| sni::reload()) else { return Ok(()) };
        // At the start there is nothing to go back to, and the mailboxes must work anyway.
        if old.is_empty() {
            panelkeel_log::error!("mail: Dovecot does not use the current certificates: {e}");
            return Ok(());
        }
        // The certificates are the only part that needs a reload, so only this can fail here.
        let restored = files::write(new, old).and_then(|()| sni::reload());
        if let Err(undo) = restored {
            panelkeel_log::error!("mail: could not go back to the earlier certificates: {undo}");
        }
        Err(e)
    }

    fn reload_mail(&mut self) -> io::Result<()> {
        sni::reload()
    }

    fn remember_answers(&mut self, owner: &Owner, keep: bool) -> io::Result<()> {
        // The parent belongs to root, so the account cannot put a link here.
        let dir = Path::new(files::SPOOL).join(&owner.user);
        if !keep {
            return match fs::remove_dir_all(&dir) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        if !dir.exists() {
            fs::create_dir(&dir)?;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            chown(&dir, Some(owner.uid), Some(owner.gid))?;
        }
        Ok(())
    }

    fn mail_usage(&self, owner: &Owner, dirs: Vec<(String, String)>) -> Vec<Usage> {
        let measure = |(address, dir): (String, String)| {
            let (mut bytes, mut changed) = (0, 0);
            let main = dir == "mail";
            let mut pending = vec![Path::new(&owner.home).join(&dir)];
            while let Some(path) = pending.pop() {
                // Of the link itself, never of what it leads to.
                let Ok(m) = fs::symlink_metadata(&path) else { continue };
                if m.uid() != owner.uid {
                    continue;
                }
                if m.is_file() {
                    bytes += m.len();
                } else if m.is_dir() {
                    if path.ends_with("new") || path.ends_with("cur") {
                        changed = changed.max(m.mtime());
                    }
                    let entries = fs::read_dir(&path).into_iter().flatten().flatten();
                    // Below "mail" are also the folders of the other mailboxes, by domain, and the archives.
                    let top = main && path == Path::new(&owner.home).join("mail");
                    pending.extend(entries.map(|e| e.path()).filter(|p| {
                        let name = p.file_name().unwrap_or_default().to_string_lossy();
                        !top || name.starts_with('.') || !(name.contains('.') || name == "archive") || !p.is_dir()
                    }));
                }
            }
            Usage { address, bytes, changed }
        };
        dirs.into_iter().map(measure).collect()
    }

    fn remove_mail(&mut self, owner: &Owner, dir: &str) -> io::Result<()> {
        checked("rm", as_account(owner, "rm")?.args(["-rf", "--", dir]), "").map(|_| ())
    }

    fn make_mail_folder(&mut self, owner: &Owner) -> io::Result<()> {
        checked("mkdir", as_account(owner, "mkdir")?.args(["-p", "-m", "0700", "--", "mail"]), "").map(|_| ())
    }

    fn repair_mail(&mut self, owner: &Owner) -> io::Result<(u64, u64)> {
        if fs::symlink_metadata(Path::new(&owner.home).join("mail")).is_err() {
            return Ok((0, 0));
        }
        // As the account and never through a link. A folder is opened before find looks into it, so each has a program of its own.
        let uid = owner.uid.to_string();
        let mut find = as_account(owner, "find")?;
        find.args(["-P", "mail", "(", "!", "-uid", &uid, "-printf", "f", "-prune", ")"]);
        find.args([
            "-o", "(", "-type", "d", "!", "-perm", "0700", "-printf", "c", "-exec", "chmod", "0700", "{}", ";", ")",
        ]);
        find.args([
            "-o", "(", "-type", "f", "!", "-perm", "0600", "-printf", "c", "-exec", "chmod", "0600", "{}", "+", ")",
        ]);
        let done = checked("find", &mut find, "")?;
        let count = |c: char| done.matches(c).count() as u64;
        Ok((count('c'), count('f')))
    }

    fn try_filter(&mut self, text: &str, message: &str) -> io::Result<Result<(String, String), String>> {
        let file = Path::new(DIR).join("trial");
        let old = Files::new();
        let trial = files::File { text: text.into(), reader: files::Reader::Exim };
        files::write(&old, &[(file.clone(), trial)].into())?;
        let run = || -> io::Result<_> {
            let out = capture(&mut exim_test(&file, false), message)?;
            let result = String::from_utf8_lossy(&out.stdout).into_owned();
            if !out.status.success() {
                let why = result.lines().find(|l| l.starts_with("Filter error")).unwrap_or("Exim does not accept it");
                return Ok(Err(why.to_owned()));
            }
            let debug = capture(&mut exim_test(&file, true), message)?;
            let text = String::from_utf8_lossy(&debug.stderr).into_owned();
            // Before this come Exim's version and settings, which are not the account's business.
            let start = text.find("\nread_message_body").map_or(text.len(), |i| i + 1);
            let end = text.find(">>>>").unwrap_or(text.len()).max(start);
            Ok(Ok((result.replace(&*file.to_string_lossy(), "filter"), text[start..end].trim_end().to_owned())))
        };
        let result = run();
        let _ = fs::remove_file(&file);
        result
    }

    fn queue(&self) -> io::Result<Vec<Queued>> {
        let mut found = vec![];
        let mut dirs = vec![Path::new(here().exim_spool).join("input")];
        while let Some(dir) = dirs.pop() {
            for entry in fs::read_dir(&dir)?.flatten() {
                let (path, name) = (entry.path(), entry.file_name().to_string_lossy().into_owned());
                // Exim can split a long queue into directories with one-letter names.
                if name.len() == 1 && entry.file_type().is_ok_and(|t| t.is_dir()) {
                    dirs.push(path);
                } else if let Some(id) = name.strip_suffix("-H") {
                    // Exim may finish a message at any moment.
                    let Ok(text) = fs::read(&path) else { continue };
                    let body = fs::metadata(dir.join(format!("{id}-D"))).map_or(0, |m| m.len());
                    found.extend(queued(id, &text, body));
                }
            }
        }
        found.sort_by_key(|q| q.time);
        Ok(found)
    }

    fn release_mail(&mut self, ids: &[String], delete: bool) -> io::Result<()> {
        for some in ids.chunks(100) {
            let mut c = Command::new(here().exim);
            // Exim's daemon delivers what is released: the broker has no network.
            let out = capture(c.current_dir("/").arg(if delete { "-Mrm" } else { "-Mt" }).args(some), "")?;
            // It also fails for a message that is already gone, which is fine.
            let left = self.queue()?;
            if left.iter().any(|q| some.contains(&q.id) && (delete || q.frozen)) {
                return Err(failed("exim", &out));
            }
        }
        Ok(())
    }

    fn folders(&self, login: &str) -> io::Result<Vec<FolderStatus>> {
        // A lone "*" finds nothing. The order of the columns is Dovecot's own.
        let args = ["-f", "tab", "mailbox", "status", "-u", login, "messages vsize guid", "INBOX", "INBOX.*"];
        let text = checked("doveadm", Command::new("doveadm").args(args).current_dir("/"), "")?;
        let row = |line: &str| {
            let mut f = line.split('\t');
            let (name, messages, bytes) = (f.next()?.to_owned(), f.next()?.parse().ok()?, f.next()?.parse().ok()?);
            Some(FolderStatus { name, guid: f.next()?.to_owned(), messages, bytes })
        };
        Ok(text.lines().skip(1).filter_map(row).collect())
    }

    fn expunge(&mut self, login: &str, folder: &Folder, query: &[String]) -> io::Result<Result<(), String>> {
        let (kind, name) = match folder {
            Folder::Name(n) => ("mailbox", n),
            Folder::Guid(g) => ("mailbox-guid", g),
        };
        let mut c = Command::new("doveadm");
        c.args(["expunge", "-u", login, kind, name, "("]).args(query).arg(")").current_dir("/");
        let out = capture(&mut c, "")?;
        if out.status.success() {
            return Ok(Ok(()));
        }
        panelkeel_log::error!("{}", failed("doveadm expunge", &out));
        Ok(Err("The mail server does not accept this search for messages.".into()))
    }

    fn end_mail_sessions(&mut self, logins: &[String]) -> io::Result<()> {
        // Dovecot looks at its files once a second at most. A mail program that
        // reconnects at once must not get in with what was valid before.
        std::thread::sleep(std::time::Duration::from_millis(1100));
        for login in logins {
            let out = capture(Command::new("doveadm").args(["kick", login]).current_dir("/"), "")?;
            // 68: nobody was signed in.
            if !out.status.success() && out.status.code() != Some(68) {
                return Err(failed("doveadm kick", &out));
            }
        }
        Ok(())
    }

    fn archive_cleaner(&self) -> ArchiveCleaner {
        Box::new(|owner, domain, kind, first| {
            let dir = format!("{ARCHIVES}/{domain}");
            // Both programs run as the account, so a link leads no further than the account may go.
            let mut find = as_account(owner, "find")?;
            find.args([&*dir, "-mindepth", "1", "-maxdepth", "1", "-type", "d", "-name"]);
            let out = capture(find.args([&*format!("{kind}.????-??-??"), "-printf", "%f\\n"]), "")?;
            if !out.status.success() {
                // Nothing was kept yet.
                let none = String::from_utf8_lossy(&out.stderr).contains("No such file");
                return if none { Ok(()) } else { Err(failed("find", &out)) };
            }
            let names = String::from_utf8_lossy(&out.stdout).into_owned();
            let old = |n: &&str| {
                let day = n.strip_prefix(kind).and_then(|n| n.strip_prefix('.'));
                day.is_some_and(|d| d < first && d.bytes().all(|b| b.is_ascii_digit() || b == b'-'))
            };
            let paths: Vec<_> = names.lines().filter(old).collect();
            // Dovecot's notes about a folder go with it.
            let notes = format!("{ARCHIVES}/.control/{domain}");
            let paths: Vec<_> = paths.iter().flat_map(|n| [format!("{dir}/{n}"), format!("{notes}/{n}")]).collect();
            if paths.is_empty() {
                return Ok(());
            }
            checked("rm", as_account(owner, "rm")?.args(["-rf", "--"]).args(paths), "").map(|_| ())
        })
    }

    fn spam_tests(&self) -> io::Result<Vec<SpamTest>> {
        super::archives::spam_rules()
    }

    fn send_mail(&mut self, owner: &Owner, to: &str, message: &str) -> io::Result<()> {
        checked("exim", as_account(owner, here().exim)?.args(["-odq", "-i", "--", to]), message).map(|_| ())
    }
}

/// Reads the first part of a file in Exim's queue, up to the message's headers.
fn queued(id: &str, text: &[u8], body: u64) -> Option<Queued> {
    let mut rest = text;
    let mut line = || -> Option<&[u8]> {
        let end = rest.iter().position(|b| *b == b'\n')?;
        let found = &rest[..end];
        rest = &rest[end + 1..];
        Some(found)
    };
    let plain = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    if line()? != format!("{id}-H").as_bytes() {
        return None;
    }
    line()?;
    let sender = plain(line()?);
    let time = plain(line()?).split(' ').next()?.parse().ok()?;
    let mut q = Queued {
        id: id.into(),
        frozen: false,
        sender: sender.trim_matches(['<', '>']).into(),
        recipients: vec![],
        size: text.len() as u64 + body,
        time,
        account: None,
        sign_in: None,
        held: false,
    };
    // Settings, then the tree of the recipients that have the message already.
    let mut done = vec![];
    let mut number = None;
    while number.is_none() {
        let this = plain(line()?);
        // Two dashes mark a value that a stranger chose.
        if let Some(setting) = this.strip_prefix('-') {
            let setting = setting.strip_prefix('-').unwrap_or(setting);
            let (name, value) = setting.split_once(' ').unwrap_or((setting, ""));
            match name {
                "frozen" => q.frozen = true,
                "auth_id" => q.sign_in = Some(value.into()),
                "aclm" | "aclc" => {
                    let (which, length) = value.split_once(' ')?;
                    // The value can have more than one line.
                    let length: usize = length.parse().ok()?;
                    let mut content = plain(line()?);
                    while content.len() < length {
                        content = content + "\n" + &plain(line()?);
                    }
                    match (name, which) {
                        ("aclm", "_me") => q.account = Some(content).filter(|c| !c.is_empty()),
                        ("aclm", "_held") => q.held = content == "1",
                        _ => {}
                    }
                }
                _ => {}
            }
        } else if let Some((_, address)) = this.split_once(' ').filter(|(t, _)| matches!(*t, "YY" | "YN" | "NY" | "NN"))
        {
            done.push(address.to_owned());
        } else if this != "XX" {
            number = Some(this.parse::<usize>().ok()?);
        }
    }
    for _ in 0..number? {
        let address = plain(line()?);
        // More can follow the address, and then the line ends in "#" and a number.
        let address = match address.rsplit_once('#') {
            Some((front, n)) if n.bytes().all(|b| b.is_ascii_digit()) => front.split(' ').next()?.to_owned(),
            _ => address,
        };
        if !done.contains(&address) {
            q.recipients.push(address);
        }
    }
    Some(q)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_queue_is_read_without_being_fooled() {
        let text = "1x-H\nDebian-exim 1 1\n<bob@b.example>\n1000 0\n-helo_name x\n-aclm _me 3\nbob\n-aclm _held 1\n1\n\
                    -aclm _x 9\na\n-frozen\n--auth_id bob@b.example\n-frozen 1001\nYN a@x.example\nNN b@x.example\n3\n\
                    a@x.example\nb@x.example\nc@x.example\n\n010F From: x\n-aclm _me 3\neve\n";
        let q = queued("1x", text.as_bytes(), 10).unwrap();
        assert_eq!((q.account.as_deref(), q.sign_in.as_deref()), (Some("bob"), Some("bob@b.example")));
        assert_eq!((q.held, q.frozen, q.time), (true, true, 1000));
        assert_eq!(q.recipients, ["c@x.example"]);
        assert!(queued("1x", b"1x-H\nx\n<>\n", 0).is_none(), "half a file");
    }
}
