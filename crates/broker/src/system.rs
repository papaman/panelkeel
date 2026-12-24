//! What the broker does to the operating system, behind a trait so that the
//! rules above it can be tested without touching one.

use crate::sites::{self, Site};
use crate::{
    apps, backup, cron, db, delivery, dns, domains, files, ftp, lists, mail, mailserver, pg, plugins, quota, record,
    resellers, server, session, ssh, ssl, stats, web, webmail,
};
use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

/// Accounts below this user id belong to the system and are never touched.
pub const MIN_UID: u32 = 1000;
/// Distributions and systemd use the numbers above this for other things.
const MAX_UID: u32 = 60000;

pub trait System:
    Send
    + files::System
    + cron::System
    + ftp::System
    + ssh::System
    + dns::System
    + domains::System
    + ssl::System
    + db::System
    + session::System
    + lists::System
    + mail::System
    + delivery::System
    + mailserver::System
    + pg::System
    + quota::System
    + plugins::System
    + resellers::System
    + web::System
    + crate::webserver::System
    + stats::System
    + apps::System
    + crate::terminal::System
    + webmail::System
    + server::System
    + crate::software::System
    + crate::personal::System
    + crate::domains::CommonDomains
    + crate::security::System
    + crate::protection::System
    + backup::System
    + crate::accounts::System
    + crate::setup::System
{
    fn user_exists(&self, user: &str) -> io::Result<bool>;
    /// The number of a user of this machine.
    fn user_number(&self, user: &str) -> io::Result<Option<u32>>;
    /// The next number above `last` that no user or group has.
    fn unused_uid(&self, last: u32) -> io::Result<u32>;
    /// Creates the user and its group, both with this number, and a home directory.
    fn create_user(&mut self, user: &str, uid: u32, home: &str, shell: &str) -> io::Result<()>;
    fn set_password(&mut self, user: &str, password: &str) -> io::Result<()>;
    fn suspend_user(&mut self, user: &str, uid: u32) -> io::Result<()>;
    fn unsuspend_user(&mut self, user: &str) -> io::Result<()>;
    fn set_shell(&mut self, user: &str, shell: &str) -> io::Result<()>;
    fn remove_user(&mut self, user: &str, uid: u32) -> io::Result<()>;
    /// Publishes or updates the account's website. `false` means no web server is set up.
    fn publish_site(&mut self, site: &Site) -> io::Result<bool>;
    fn withdraw_site(&mut self, user: &str) -> io::Result<()>;
    /// Deletes the visitor logs of websites that are gone.
    fn remove_logs(&mut self, websites: &[String]) -> io::Result<()>;
    /// Megabytes and number of files under the home directory.
    fn usage(&self, home: &str, uid: u32) -> (u64, u64);
    fn hostname(&self) -> String;
    fn load(&self) -> [f64; 3];
}

/// Every account is in this group. It owns no files.
const ACCOUNTS: &str = "panelkeel-accounts";

/// Uses the shadow-utils commands that every mainstream distribution ships.
pub struct Linux;

/// Whether somebody disabled this service of the system. Not so for one that failed or is missing.
pub(crate) fn is_switched_off(unit: &str) -> bool {
    let args = ["show", "--property=UnitFileState", "--value", "--", unit];
    let state = Command::new("systemctl").args(args).stderr(Stdio::null()).output();
    state.is_ok_and(|o| String::from_utf8_lossy(&o.stdout).trim() == "disabled")
}

pub(crate) fn run<S: AsRef<OsStr>>(
    program: &str,
    args: impl IntoIterator<Item = S>,
    stdin: Option<&str>,
) -> io::Result<()> {
    let args: Vec<_> = args.into_iter().map(|a| a.as_ref().to_owned()).collect();
    let note = record::Command::new(program, &args);
    let mut child = Command::new(program)
        .args(&args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .inspect_err(|e| note.failed(&e.to_string()))?;
    if let (Some(text), Some(mut pipe)) = (stdin, child.stdin.take()) {
        pipe.write_all(text.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    if out.status.success() {
        note.done();
        return Ok(());
    }
    let why = String::from_utf8_lossy(&out.stderr);
    note.failed(&why);
    Err(io::Error::other(format!("{program} failed ({}): {}", out.status, why.trim())))
}

impl System for Linux {
    fn user_exists(&self, user: &str) -> io::Result<bool> {
        // getent also sees users from LDAP and similar sources. 2 means "not found".
        for database in ["passwd", "group"] {
            let status = Command::new("getent")
                .args([database, user])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            match status.code() {
                Some(0) => return Ok(true),
                Some(2) => {}
                _ => return Err(io::Error::other("getent failed")),
            }
        }
        Ok(false)
    }

    fn user_number(&self, user: &str) -> io::Result<Option<u32>> {
        let text = fs::read_to_string("/etc/passwd")?;
        let line = text.lines().find_map(|l| l.strip_prefix(user)?.strip_prefix(':'));
        Ok(line.and_then(|l| l.split(':').nth(1)?.parse().ok()))
    }

    fn unused_uid(&self, last: u32) -> io::Result<u32> {
        // The number is the third field in both files.
        let ids = |file| -> io::Result<Vec<u32>> {
            let text = fs::read_to_string(file)?;
            Ok(text.lines().filter_map(|l| l.split(':').nth(2)?.parse().ok()).collect())
        };
        let taken: HashSet<u32> = ids("/etc/passwd")?.into_iter().chain(ids("/etc/group")?).collect();
        ((last + 1).max(MIN_UID)..=MAX_UID)
            .find(|id| !taken.contains(id))
            .ok_or_else(|| io::Error::other("this server has no user number left"))
    }

    fn create_user(&mut self, user: &str, uid: u32, home: &str, shell: &str) -> io::Result<()> {
        // For rules that other services have about all accounts, such as sshd.
        // A system group: its number is below those of the accounts.
        run("groupadd", ["--force", "--system", ACCOUNTS], None)?;
        run(
            "useradd",
            [
                "--create-home",
                "--groups",
                ACCOUNTS,
                "--user-group",
                "--uid",
                &uid.to_string(),
                "--key",
                "HOME_MODE=0710",
                "--home-dir",
                home,
                "--shell",
                shell,
                "--",
                user,
            ],
            None,
        )
        .inspect_err(|_| {
            // Without a home directory it fails, but leaves the user.
            if self.user_number(user).ok().flatten() == Some(uid) {
                let _ = run("userdel", ["--", user], None);
            }
        })?;
        let made = fs::symlink_metadata(home).and_then(|m| {
            if (m.uid(), m.gid()) != (uid, uid) || !m.is_dir() {
                return Err(io::Error::other("the new home directory has an unexpected owner"));
            }
            // Runs as the new user, so root never writes inside a home directory.
            let status = Command::new("mkdir")
                .args(["-m", "0750", "--", "public_html", "tmp", "logs"])
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .current_dir(home)
                .uid(uid)
                .gid(uid)
                .stdin(Stdio::null())
                .status()?;
            if status.success() { Ok(()) } else { Err(io::Error::other("could not create the home folders")) }
        });
        if made.is_err() {
            let _ = run("userdel", ["--remove", "--", user], None);
        }
        made
    }

    fn set_password(&mut self, user: &str, password: &str) -> io::Result<()> {
        // SHA-512 hashes move between distributions; yescrypt ones do not.
        run("chpasswd", ["--crypt-method", "SHA512"], Some(&format!("{user}:{password}\n")))
    }

    fn suspend_user(&mut self, user: &str, uid: u32) -> io::Result<()> {
        // The expiry date also stops SSH keys, which a locked password does not.
        run("usermod", ["--lock", "--expiredate", "1", "--shell", "/bin/false", "--", user], None)?;
        kill_all(uid);
        Ok(())
    }

    fn unsuspend_user(&mut self, user: &str) -> io::Result<()> {
        run("usermod", ["--unlock", "--expiredate", "", "--", user], None)
    }

    fn set_shell(&mut self, user: &str, shell: &str) -> io::Result<()> {
        run("usermod", ["--shell", shell, "--", user], None)
    }

    fn remove_user(&mut self, user: &str, uid: u32) -> io::Result<()> {
        run("usermod", ["--lock", "--expiredate", "1", "--", user], None)?;
        kill_all(uid);
        cron::forget(self, user)?;
        run("userdel", ["--remove", "--", user], None)
    }

    fn publish_site(&mut self, site: &Site) -> io::Result<bool> {
        sites::publish(site)
    }

    fn withdraw_site(&mut self, user: &str) -> io::Result<()> {
        sites::withdraw(user)
    }

    fn remove_logs(&mut self, websites: &[String]) -> io::Result<()> {
        sites::remove_logs(websites)
    }

    fn usage(&self, home: &str, uid: u32) -> (u64, u64) {
        let (mut blocks, mut files) = (0, 0);
        let mut seen = HashSet::new();
        let mut pending = vec![Path::new(home).to_path_buf()];
        while let Some(path) = pending.pop() {
            let Ok(m) = fs::symlink_metadata(&path) else { continue };
            if m.uid() == uid && (m.nlink() == 1 || m.is_dir() || seen.insert((m.dev(), m.ino()))) {
                blocks += m.blocks();
                files += 1;
            }
            if m.is_dir()
                && let Ok(entries) = fs::read_dir(&path)
            {
                pending.extend(entries.flatten().map(|e| e.path()));
            }
        }
        ((blocks * 512).div_ceil(1 << 20), files)
    }

    fn hostname(&self) -> String {
        rustix::system::uname().nodename().to_string_lossy().into_owned()
    }

    fn load(&self) -> [f64; 3] {
        let text = fs::read_to_string("/proc/loadavg").unwrap_or_default();
        let mut n = text.split(' ').map(|v| v.parse().unwrap_or(0.0));
        std::array::from_fn(|_| n.next().unwrap_or(0.0))
    }
}

pub(crate) fn kill_all(uid: u32) {
    // The check is repeated here because a wrong id would stop system services.
    if uid >= MIN_UID {
        let args = ["--signal", "KILL", "--uid", &uid.to_string()];
        let note = record::Command::new("pkill", &args);
        let status = Command::new("pkill").args(args).env_clear().env("PATH", "/usr/bin:/bin").status();
        // pkill fails when there is nothing to stop, which is fine.
        note.tool(status.is_ok_and(|s| s.success()), "");
        // systemd ran a manager for a user who was signed in. Killed, here or by the runner of apps before,
        // it would stay in the list of failed services. The limit is for the unexpected: nothing is left to wait for.
        if Path::new("/run/systemd/system").exists() {
            let unit = format!("user@{uid}.service");
            let state = Command::new("systemctl").args(["show", "--property=ActiveState", "--value", &unit]).output();
            let state = state.map(|o| o.stdout).unwrap_or_default();
            if !state.starts_with(b"inactive") {
                let _ = run("timeout", ["5", "systemctl", "stop", &unit], None);
                let _ = run("systemctl", ["reset-failed", &unit], None);
            }
        }
    }
}
