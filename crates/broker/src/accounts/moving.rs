//! Where home directories are, and how one moves to another disk.
//!
//! The account is suspended while its files are copied, so that nothing
//! changes them. The copy is made by the account's own user in a folder that
//! only root can enter from outside, and takes its final name when it is
//! complete. A link stays at the old place, because customers' programs have
//! the old path in their settings.

use super::*;
use crate::{Panel, access, record, store};
use panelkeel_proto::accounts::is_home_root;
use std::os::unix::fs::{DirBuilderExt, chown, symlink};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

/// A copy may take this long, in seconds.
const LONGEST: u64 = 24 * 3600;
const REASON: &str = "The account is moving to another disk.";

/// Whose files, from where to where.
#[derive(Debug, Clone)]
pub struct Copy {
    pub user: String,
    pub uid: u32,
    pub from: String,
    pub to: String,
}

/// The long part, for which nobody waits.
pub trait Mover: Send + Sync {
    /// Makes a complete copy at the new place, or nothing at all.
    fn copy(&self, c: &Copy) -> io::Result<()>;
    /// Removes the files at the old place, and leaves a link to the new one there.
    fn clear(&self, c: &Copy) -> io::Result<()>;
}

pub trait System {
    /// Path, free and total megabytes.
    fn home_disks(&self) -> io::Result<Vec<(String, u64, u64)>>;
    /// Nothing is there, or only a link that a move left.
    fn home_is_free(&self, home: &str) -> io::Result<bool>;
    /// Makes `/home/USER` and every old place of the account a link to its home. Without a home, removes the links.
    fn link_home(&mut self, user: &str, home: Option<&str>) -> io::Result<()>;
    /// Says where the user's home is, without touching any file.
    fn set_home(&mut self, user: &str, home: &str) -> io::Result<()>;
    fn mover(&self) -> Arc<dyn Mover>;
}

pub(super) fn is_our_link(path: &str) -> bool {
    let to_home = |to: PathBuf| to.parent().and_then(Path::to_str).is_some_and(is_home_root);
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_symlink() && m.uid() == 0)
        && std::fs::read_link(path).is_ok_and(to_home)
}

/// The mount points among those that may hold home directories, from the kernel's list of mounts.
fn mounted(list: &str) -> BTreeSet<String> {
    let points = list.lines().filter_map(|l| l.split(' ').nth(4));
    points.filter(|p| is_home_root(p)).map(str::to_owned).chain(["/home".to_owned()]).collect()
}

impl System for system::Linux {
    fn home_disks(&self) -> io::Result<Vec<(String, u64, u64)>> {
        let mut found = Vec::new();
        for path in mounted(&std::fs::read_to_string("/proc/self/mountinfo")?) {
            let m = std::fs::symlink_metadata(&path)?;
            if !m.is_dir() || m.uid() != 0 || m.mode() & 0o022 != 0 {
                panelkeel_log::warn!("{path} is not used for home directories, because others than root can change it");
                continue;
            }
            let s = rustix::fs::statvfs(&path)?;
            let mb = |blocks: u64| ((u128::from(blocks) * u128::from(s.f_frsize)) >> 20) as u64;
            found.push((path, mb(s.f_bavail), mb(s.f_blocks)));
        }
        Ok(found)
    }
    fn home_is_free(&self, home: &str) -> io::Result<bool> {
        match std::fs::symlink_metadata(home) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e),
            Ok(_) => Ok(is_our_link(home)),
        }
    }
    fn link_home(&mut self, user: &str, home: Option<&str>) -> io::Result<()> {
        for root in mounted(&std::fs::read_to_string("/proc/self/mountinfo")?) {
            let place = format!("{root}/{user}");
            if home == Some(&place) {
                continue;
            }
            let was_link = is_our_link(&place);
            if was_link {
                std::fs::remove_file(&place)?;
            }
            if let Some(home) = home
                && (was_link || root == "/home" && !Path::new(&place).exists())
            {
                symlink(home, &place)?;
            }
        }
        Ok(())
    }
    fn set_home(&mut self, user: &str, home: &str) -> io::Result<()> {
        system::run("usermod", ["--home", home, "--", user], None)
    }
    fn mover(&self) -> Arc<dyn Mover> {
        Arc::new(Programs)
    }
}

struct Programs;

/// A program that runs as the account's user. `timeout` stays root, so that the customer cannot stop it.
fn as_user(uid: u32, folder: &str, args: &[&str]) -> io::Result<Command> {
    if uid < system::MIN_UID {
        return Err(io::Error::other("not an account's user"));
    }
    let mut c = Command::new("/usr/bin/timeout");
    c.args(["--kill-after=5", &LONGEST.to_string(), "nice", "-n", "10", "setpriv"]);
    c.args([format!("--reuid={uid}"), format!("--regid={uid}")]);
    c.args(["--clear-groups", "--no-new-privs", "--inh-caps=-all", "env", "-C", folder]).args(args);
    c.env_clear().env("PATH", "/usr/bin:/bin").env("LC_ALL", "C").current_dir("/");
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    Ok(c)
}

fn finished(name: &str, out: std::process::Output) -> io::Result<()> {
    if out.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&out.stderr);
    let last: Vec<&str> = text.lines().rev().take(3).collect();
    Err(io::Error::other(format!("{name} failed ({}): {}", out.status, last.join("; "))))
}

/// The folder for the copy, on the new disk. Accounts can go through it only to what is theirs.
fn staging(c: &Copy) -> io::Result<PathBuf> {
    let root = Path::new(&c.to).parent().ok_or(io::ErrorKind::InvalidInput)?;
    Ok(root.join(format!(".panelkeel-move-{}", c.user)))
}

/// Deletes everything in a folder of the account, as its user, and then the empty folder.
fn delete(uid: u32, folder: &Path) -> io::Result<()> {
    if !folder.exists() {
        return Ok(());
    }
    let text = folder.to_str().ok_or(io::ErrorKind::InvalidInput)?;
    // Folders that their owner cannot write to would keep their content.
    let args = ["find", ".", "-xdev", "-type", "d", "!", "-perm", "-0700", "-exec", "chmod", "u+rwx", "{}", ";"];
    finished("find", as_user(uid, text, &args)?.output()?)?;
    let args = ["find", ".", "-xdev", "-mindepth", "1", "-delete"];
    finished("find", as_user(uid, text, &args)?.output()?)?;
    std::fs::remove_dir(folder)
}

impl Mover for Programs {
    fn copy(&self, c: &Copy) -> io::Result<()> {
        let folder = staging(c)?;
        let new = folder.join("home");
        // From an attempt that was interrupted.
        delete(c.uid, &new)?;
        if folder.exists() {
            std::fs::remove_dir(&folder)?;
        }
        std::fs::DirBuilder::new().mode(0o711).create(&folder)?;
        std::fs::DirBuilder::new().mode(0o700).create(&new)?;
        chown(&new, Some(c.uid), Some(c.uid))?;
        let note = record::Command::new("tar", &[c.from.as_str(), c.to.as_str()]);
        let new_text = new.to_str().ok_or(io::ErrorKind::InvalidInput)?;
        let copied = (|| {
            let pack = ["tar", "--create", "--file=-", "--one-file-system", "--sparse", "--", "."];
            let unpack = ["tar", "--extract", "--file=-", "--preserve-permissions", "--delay-directory-restore"];
            let mut from = as_user(c.uid, &c.from, &pack)?.stdout(Stdio::piped()).spawn()?;
            let input = from.stdout.take().ok_or(io::ErrorKind::BrokenPipe)?;
            let to = as_user(c.uid, new_text, &unpack)?.stdin(input).output()?;
            let from = from.wait_with_output()?;
            // The reader's error is the reason if the writer only saw the end.
            finished("reading the files", from).and(finished("writing the files", to))
        })();
        let placed = copied.and_then(|()| {
            if is_our_link(&c.to) {
                std::fs::remove_file(&c.to)?;
            }
            // The old files are deleted afterwards, so the new ones must survive a power cut.
            rustix::fs::syncfs(std::fs::File::open(&folder)?)?;
            // Refuses to replace anything, unlike `rename`.
            rustix::fs::renameat_with(
                rustix::fs::CWD,
                &new,
                rustix::fs::CWD,
                &c.to,
                rustix::fs::RenameFlags::NOREPLACE,
            )?;
            std::fs::remove_dir(&folder)?;
            std::fs::File::open(Path::new(&c.to).parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
        });
        match placed {
            Ok(()) => {
                note.done();
                Ok(())
            }
            Err(e) => {
                note.failed(&e.to_string());
                if let Err(e) = delete(c.uid, &new).and_then(|()| std::fs::remove_dir(&folder)) {
                    panelkeel_log::error!("an incomplete copy is still in {}: {e}", folder.display());
                }
                Err(e)
            }
        }
    }

    fn clear(&self, c: &Copy) -> io::Result<()> {
        delete(c.uid, Path::new(&c.from))?;
        symlink(&c.to, &c.from)
    }
}

/// What the tests' system knows about disks.
pub struct Fake {
    pub disks: Vec<(String, u64, u64)>,
    pub taken: BTreeSet<String>,
    pub homes: BTreeMap<String, String>,
    pub fail: bool,
}

impl Default for Fake {
    fn default() -> Self {
        let disks = vec![("/home".into(), 10_000, 20_000), ("/home2".into(), 50_000, 80_000)];
        Self { disks, taken: BTreeSet::new(), homes: BTreeMap::new(), fail: false }
    }
}

struct FakeMover(bool);

impl Mover for FakeMover {
    fn copy(&self, _: &Copy) -> io::Result<()> {
        if self.0 { Err(io::Error::other("told to fail")) } else { Ok(()) }
    }
    fn clear(&self, _: &Copy) -> io::Result<()> {
        Ok(())
    }
}

impl System for FakeSystem {
    fn home_disks(&self) -> io::Result<Vec<(String, u64, u64)>> {
        Ok(self.accounts.moving.disks.clone())
    }
    fn home_is_free(&self, home: &str) -> io::Result<bool> {
        Ok(!self.accounts.moving.taken.contains(home))
    }
    fn link_home(&mut self, _: &str, _: Option<&str>) -> io::Result<()> {
        Ok(())
    }
    fn set_home(&mut self, user: &str, home: &str) -> io::Result<()> {
        self.accounts.moving.homes.insert(user.into(), home.into());
        Ok(())
    }
    fn mover(&self) -> Arc<dyn Mover> {
        Arc::new(FakeMover(self.accounts.moving.fail))
    }
}

pub(super) fn root_of(home: &str) -> &str {
    home.rsplit_once('/').map_or("", |(root, _)| root)
}

pub(super) fn roots<S: system::System>(p: &Inner<S>) -> Result<Vec<HomeRoot>, Failure> {
    let disks = p.system.home_disks().map_err(internal("look at the disks"))?;
    let accounts = |path: &str| p.store.state.accounts.values().filter(|a| root_of(&a.home) == path).count() as u64;
    let mut all: Vec<HomeRoot> = disks
        .into_iter()
        .map(|(path, free_mb, total_mb)| HomeRoot { accounts: accounts(&path), path, free_mb, total_mb })
        .collect();
    all.sort_by_key(|r| std::cmp::Reverse(r.free_mb));
    Ok(all)
}

pub(super) fn check_root<S: system::System>(p: &Inner<S>, root: &str) -> Result<(), Failure> {
    if is_home_root(root) && roots(p)?.iter().any(|r| r.path == root) {
        return Ok(());
    }
    reject(
        "Home directories can only be in /home, or in a disk that is mounted at a place such as /home2, \
         and have the name of the account.",
    )
}

/// Writes the new path into everything that the panel keeps.
pub(super) fn relocate(state: &store::State, user: &str, old: &str, new: &str) -> serde_json::Result<store::State> {
    fn walk(v: &mut Value, old: &str, new: &str) {
        match v {
            Value::String(s) => {
                let rest = s.strip_prefix('|').unwrap_or(s).strip_prefix(old);
                if let Some(rest) = rest.filter(|r| r.is_empty() || r.starts_with(['/', ' '])) {
                    let pipe = if s.starts_with('|') { "|" } else { "" };
                    *s = format!("{pipe}{new}{rest}");
                }
            }
            Value::Array(all) => all.iter_mut().for_each(|v| walk(v, old, new)),
            Value::Object(all) => all.values_mut().for_each(|v| walk(v, old, new)),
            _ => {}
        }
    }
    let mut all = serde_json::to_value(state)?;
    walk(&mut all, old, new);
    let mut state: store::State = serde_json::from_value(all)?;
    if let Some(a) = state.accounts.get_mut(user) {
        a.home = new.into();
    }
    Ok(state)
}

/// The names that an account had before.
pub(crate) fn former_names(state: &store::State, user: &str) -> Vec<String> {
    state.account_part.former.iter().filter(|(_, now)| *now == user).map(|(old, _)| old.clone()).collect()
}

pub(super) fn why(e: Failure) -> String {
    match e {
        Failure::Rejected(text) => text,
        other => format!("{other:?}"),
    }
}

/// Refuses work on an account while its files are on their way.
pub(crate) fn not_moving<S: system::System>(p: &Inner<S>, op: &AnyOp) -> Result<(), Failure> {
    let renaming = p.store.state.renaming.as_ref().filter(|j| !p.renaming && !j.settled);
    if p.moving.is_empty() && renaming.is_none() {
        return Ok(());
    }
    match access::account_of(p, op) {
        Some(user) if renaming.is_some_and(|j| j.is_about(&user)) && !session::only_reads(op) => reject(format!(
            "The account {user} is getting another name, and the panel could not finish that yet. It tries again \
             every minute."
        )),
        Some(user) if p.moving.contains(&user) && !session::only_reads(op) => reject(format!(
            "The account {user} is moving to another disk, or its mail to another server. Try again when that is \
                 finished."
        )),
        _ => Ok(()),
    }
}

impl<S: system::System> Panel<S> {
    pub(crate) fn move_home(&self, caller: &Caller, user: String, root: String) -> Result<Reply, Failure> {
        let (mover, copy, suspended) = {
            let mut p = self.lock();
            caller.need("rearrange-accts")?;
            let a = p.account(&user)?.clone();
            check_root(&p, &root)?;
            if root_of(&a.home) == root {
                return reject(format!("The account is in {root} already."));
            }
            let to = format!("{root}/{user}");
            if !p.system.home_is_free(&to).map_err(internal("look at the new place"))? {
                return reject(format!("Something is at {to} already."));
            }
            let used = p.system.usage(&a.home, a.uid).0;
            let free = roots(&p)?.iter().find(|r| r.path == root).map_or(0, |r| r.free_mb);
            // A disk that is full to the last byte helps nobody.
            if used + used / 20 + 100 > free {
                return reject(format!("The account has {used} MB, and {root} has only {free} MB free."));
            }
            // Their users are locked during the move.
            p.servers_answer(&user)?;
            if !p.moving.insert(user.clone()) {
                return reject("The account is moving already.");
            }
            let suspended = a.suspension.is_some();
            if !suspended {
                let op =
                    AnyOp::SuspendAccount { user: user.clone(), reason: REASON.into(), lock: true, leave_ftp: false };
                p.moving.remove(&user);
                let done = p.run(Caller::root(session::How::Local), op);
                p.moving.insert(user.clone());
                if let Err(e) = done {
                    p.moving.remove(&user);
                    return Err(e);
                }
            }
            (p.system.mover(), Copy { user: user.clone(), uid: a.uid, from: a.home, to }, suspended)
        };
        let copied = mover.copy(&copy);
        let mut p = self.lock();
        let mut notes = Vec::new();
        let done = copied.map_err(internal("copy the files")).and_then(|()| {
            p.system.set_home(&user, &copy.to).map_err(internal("change the home directory"))?;
            let new = relocate(&p.store.state, &user, &copy.from, &copy.to);
            let saved = new.map_err(io::Error::other).and_then(|new| p.store.update(|s| *s = new));
            if let Err(e) = saved {
                if let Err(e) = p.system.set_home(&user, &copy.from) {
                    panelkeel_log::error!("{user} has the wrong home directory: {e}");
                }
                return Err(internal("save the new place")(e));
            }
            Ok(())
        });
        p.moving.remove(&user);
        let moved = done.is_ok();
        // With the new paths, or as it was.
        if let Err(e) = p.renew(&user, suspended) {
            notes.push(format!("Not everything uses the new place yet: {}", why(e)));
        }
        drop(p);
        if moved {
            if let Err(e) = mover.clear(&copy) {
                panelkeel_log::error!("the old files of {user} are still in {}: {e}", copy.from);
                notes.push(format!("Some of the old files are still in {}. Delete them yourself.", copy.from));
            }
            self.lock().link_homes(&user, &copy.to);
        }
        done.map(|()| Reply::Moved { home: copy.to, notes })
    }
}

impl<S: system::System> Inner<S> {
    /// Keeps every old path of the account leading to its home, also those with a name that it had before.
    pub(super) fn link_homes(&mut self, user: &str, home: &str) {
        let former: Vec<String> = former_names(&self.store.state, user);
        for name in std::iter::once(user.to_owned()).chain(former) {
            if let Err(e) = self.system.link_home(&name, Some(home)) {
                panelkeel_log::error!("no link leads from the old home of {name} to the new one: {e}");
            }
        }
    }

    /// Writes every service's settings for the account again, and ends the suspension of a move.
    pub(super) fn renew(&mut self, user: &str, stays_suspended: bool) -> Result<(), Failure> {
        let a = self.account(user)?.clone();
        quota::enforce(self, a.uid, a.limits.quota_mb).map_err(internal("set the disk limit"))?;
        if stays_suspended {
            let site = self.site(user, true)?;
            self.system.publish_site(&site).map_err(internal("publish the website"))?;
            return crate::mail::refresh(self).map_err(internal("tell the mail server"));
        }
        self.run(Caller::root(session::How::Local), AnyOp::UnsuspendAccount { user: user.into() })?;
        crate::mail::refresh(self).map_err(internal("tell the mail server"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_disks_beside_home_hold_accounts() {
        let list = "22 1 8:1 / / rw - ext4 /dev/sda1 rw\n30 22 8:2 / /home2 rw shared:2 - ext4 /dev/sda2 rw\n\
                    31 22 8:3 / /home/bob rw - ext4 /dev/sda3 rw\n32 22 8:4 / /homes/x rw - ext4 /dev/sda4 rw\n\
                    33 22 8:5 / /srv/home rw - ext4 /dev/sda5 rw\n";
        assert_eq!(mounted(list), ["/home".to_owned(), "/home2".to_owned()].into());
        for bad in ["", "/", "/hom", "/home/", "/home/x", "/home2/", "/home..", "/home 2", "home"] {
            assert!(!is_home_root(bad), "{bad}");
        }
    }

    #[test]
    fn saved_paths_follow_and_similar_ones_stay() {
        let mut state = store::State::default();
        state.account_part.saved = serde_json::from_value(serde_json::json!({ "root": { "x": {
            "a": "/home/bob", "b": ["/home/bob/x", "|/home/bob/in.pl a"], "c": "/home/bobby/x", "d": "see /home/bob" } } }))
        .unwrap();
        let new = relocate(&state, "bob", "/home/bob", "/home2/bob").unwrap();
        let now = serde_json::to_value(&new.account_part.saved["root"]["x"]).unwrap();
        assert_eq!(
            now,
            serde_json::json!({ "a": "/home2/bob", "b": ["/home2/bob/x", "|/home2/bob/in.pl a"], "c": "/home/bobby/x",
                "d": "see /home/bob" })
        );
    }
}
