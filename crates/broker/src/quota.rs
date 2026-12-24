//! Disk limits that the kernel enforces, and changes to the settings of one account.

use crate::store::Account;
use crate::{Caller, FakeSystem, Inner, Panel, internal, mail, reject, resellers, stats, system, validate};
use nix::errno::Errno;
use nix::sys::quota::{Dqblk, QuotaType, QuotaValidFlags, quotactl_get, quotactl_set};
use panelkeel_proto::{Failure, Limit, Limits, quota::*};
use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

/// What this part does to the operating system.
pub trait System {
    /// Why disk limits have no effect on this server, or nothing if they have.
    fn quota_problem(&self) -> Option<String>;
    /// Megabytes. Call it only if there is no problem.
    fn set_quota(&mut self, uid: u32, limit: Limit) -> io::Result<()>;
    /// Bytes and files.
    fn quota_usage(&self, uid: u32) -> io::Result<(u64, u64)>;
}

const HOMES: &str = "/home";

/// Finds the device of the file system with these home directories. The error is for people.
fn device(homes: &str) -> Result<PathBuf, String> {
    let read = |e: io::Error| format!("the file system of {homes} could not be examined ({e})");
    let dev = std::fs::metadata(homes).map_err(read)?.dev();
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").map_err(read)?;
    let number = format!("{}:{}", rustix::fs::major(dev), rustix::fs::minor(dev));
    let source = supported(&mounts, &number)?;
    // The name in the list of mounts can be one that does not exist, such as /dev/root.
    let by_number = PathBuf::from(format!("/dev/block/{number}"));
    let device = if by_number.exists() { by_number } else { PathBuf::from(source) };
    match quotactl_get(QuotaType::USRQUOTA, &device, 0) {
        // The second: nobody has set a limit for this user yet.
        Ok(_) | Err(Errno::ENOENT) => Ok(device),
        Err(Errno::ESRCH) => Err("quotas are not switched on (see “quotaon”)".into()),
        Err(e) => Err(format!("the kernel does not answer questions about quotas ({})", e.desc())),
    }
}

/// Reads the list of mounts. Returns the name of the device if its options enforce user quotas.
fn supported(mounts: &str, number: &str) -> Result<String, String> {
    let line = mounts.lines().find(|l| l.split(' ').nth(2) == Some(number));
    let details = line.and_then(|l| l.split_once(" - ")).map(|(_, d)| d.split(' ').collect::<Vec<_>>());
    let Some([kind, source, options]) = details.as_deref() else {
        return Err(format!("the file system of {HOMES} is not in the list of mounts"));
    };
    if !["ext2", "ext3", "ext4", "xfs"].contains(kind) {
        return Err(format!("the file system “{kind}” of {HOMES} is not supported"));
    }
    // Others, such as uqnoenforce, only count.
    let on = |o: &str| ["usrquota", "uquota"].contains(&o) || o.starts_with("usrjquota=");
    if !options.split(',').any(on) {
        return Err(format!("the file system of {HOMES} is mounted without the option “usrquota”"));
    }
    Ok((*source).to_owned())
}

/// The kernel counts in units of 1024 bytes, and 0 means unlimited.
fn blocks(limit: Limit) -> u64 {
    limit.unwrap_or(0).saturating_mul(1024)
}

impl System for system::Linux {
    fn quota_problem(&self) -> Option<String> {
        device(HOMES).err()
    }
    fn set_quota(&mut self, uid: u32, limit: Limit) -> io::Result<()> {
        if uid < system::MIN_UID {
            return Err(io::Error::other("not an account's user"));
        }
        let mut new = Dqblk::default();
        new.set_blocks_soft_limit(blocks(limit));
        new.set_blocks_hard_limit(blocks(limit));
        // An account has files on one of the disks only, but could write to any that is open to all.
        for device in self.devices()? {
            quotactl_set(QuotaType::USRQUOTA, &device, uid as i32, &new, QuotaValidFlags::QIF_BLIMITS)?;
        }
        Ok(())
    }
    fn quota_usage(&self, uid: u32) -> io::Result<(u64, u64)> {
        let (mut bytes, mut files) = (0, 0);
        for device in self.devices()? {
            match quotactl_get(QuotaType::USRQUOTA, &device, uid as i32) {
                Ok(q) => {
                    bytes += q.occupied_space().unwrap_or(0);
                    files += q.allocated_inodes().unwrap_or(0);
                }
                Err(Errno::ENOENT) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok((bytes, files))
    }
}

impl system::Linux {
    /// The disks with home directories that enforce limits. The first is always among them.
    fn devices(&self) -> io::Result<std::collections::BTreeSet<PathBuf>> {
        let mut found = std::collections::BTreeSet::from([device(HOMES).map_err(io::Error::other)?]);
        for (path, ..) in crate::accounts::moving::System::home_disks(self)? {
            match device(&path) {
                Ok(device) => drop(found.insert(device)),
                Err(why) => panelkeel_log::warn!("disk limits do not count in {path}: {why}"),
            }
        }
        Ok(found)
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    pub problem: Option<String>,
    pub limits: BTreeMap<u32, Limit>,
}

impl System for FakeSystem {
    fn quota_problem(&self) -> Option<String> {
        self.quota.problem.clone()
    }
    fn set_quota(&mut self, uid: u32, limit: Limit) -> io::Result<()> {
        self.quota.limits.insert(uid, limit);
        Ok(())
    }
    fn quota_usage(&self, _: u32) -> io::Result<(u64, u64)> {
        Ok((14 << 20, 3))
    }
}

/// Gives the kernel the limit of an account. Without support this does
/// nothing, and `Status` says so.
pub(crate) fn enforce<S: system::System>(p: &mut Inner<S>, uid: u32, limit: Limit) -> io::Result<()> {
    if p.system.quota_problem().is_some() { Ok(()) } else { p.system.set_quota(uid, limit) }
}

pub(crate) fn check_limits(limits: &Limits) -> Result<(), Failure> {
    for (label, text) in
        [("feature list", &limits.feature_list), ("theme", &limits.theme), ("language", &limits.language)]
    {
        validate::line(label, text, 64).map_err(Failure::Rejected)?;
    }
    Ok(())
}

/// The account's limits after a change of its package from `old` to `new`.
pub(crate) fn merged(account: &Limits, old: &Limits, new: &Limits) -> Result<Limits, Failure> {
    let fields = |l: &Limits| serde_json::to_value(l).map_err(|e| Failure::Rejected(e.to_string()));
    let (mut out, old, new) = (fields(account)?, fields(old)?, fields(new)?);
    for (name, value) in new.as_object().into_iter().flatten().filter(|(name, v)| old[name.as_str()] != **v) {
        out[name.as_str()] = value.clone();
    }
    let merged: Limits = serde_json::from_value(out).map_err(|e| Failure::Rejected(e.to_string()))?;
    let read = |v: serde_json::Value| serde_json::from_value(v).map_err(|e| Failure::Rejected(e.to_string()));
    let extensions = crate::accounts::merged_extensions(account, &read(old)?, &read(new)?);
    Ok(Limits { extensions, ..merged })
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        // A fact about the server that every account can find out.
        Op::Status => Ok(Reply::Status(p.system.quota_problem())),
        Op::Set { user, quota_mb } => {
            caller.need("quota")?;
            let mut limits = p.account(&user)?.limits.clone();
            limits.quota_mb = quota_mb;
            within(p, caller, &user, &limits)?;
            p.change_limits(&user, limits, |_| ())?;
            Ok(Reply::Status(p.system.quota_problem()))
        }
        Op::Read { user } => {
            caller.need("edit-account")?;
            let account = p.account(&user)?.clone();
            Ok(Reply::Account(Box::new(p.info(&user, &account))))
        }
        Op::Modify { user, limits, contact_email, created_at } => {
            caller.need("edit-account")?;
            p.account(&user)?;
            check_limits(&limits)?;
            validate::email(&contact_email).map_err(Failure::Rejected)?;
            let old = p.account(&user)?.limits.clone();
            crate::accounts::check_extensions(p, &limits, &old)?;
            crate::accounts::check_team(&limits, &old)?;
            resellers::may_choose(&p.store.state, caller, &limits, Some(&old), resellers::For::Account)?;
            within(p, caller, &user, &limits)?;
            if created_at.is_some_and(|at| !(0..=crate::now() + 86400).contains(&at)) {
                return reject("The start date is not a time in the past.");
            }
            let contacts = p.contacts(&user)?;
            p.change_limits(&user, *limits, |a| {
                a.contact_email = contact_email;
                a.created_at = created_at.unwrap_or(a.created_at);
            })?;
            p.contacts_changed(&user, contacts);
            let account = p.account(&user)?.clone();
            Ok(Reply::Account(Box::new(p.info(&user, &account))))
        }
        Op::Usage { account } => {
            caller.may_use(&account)?;
            let a = p.account(&account)?.clone();
            let unenforced = p.system.quota_problem();
            let (bytes, files) = match unenforced {
                None => p.system.quota_usage(a.uid).map_err(internal("read the disk usage"))?,
                Some(_) => {
                    let info = p.info(&account, &a);
                    (info.disk_used_mb << 20, info.inodes_used)
                }
            };
            Ok(Reply::Usage { bytes, files, limit_mb: a.limits.quota_mb, unenforced })
        }
    }
}

/// Whether a reseller may give this account these limits.
pub(crate) fn within<S: system::System>(
    p: &mut Inner<S>,
    caller: &Caller,
    user: &str,
    limits: &Limits,
) -> Result<(), Failure> {
    let package = p.account(user)?.package.clone();
    resellers::within_limits(p, caller, vec![resellers::Promise::new(user, &package, limits)])
}

impl<S: system::System> Inner<S> {
    /// Applies new limits, and changes to the record that belong to them.
    pub(crate) fn change_limits(
        &mut self,
        user: &str,
        limits: Limits,
        change: impl FnOnce(&mut Account),
    ) -> Result<(), Failure> {
        let (uid, suspended) = (self.account(user)?.uid, self.account(user)?.suspension.is_some());
        if !suspended {
            self.system
                .set_shell(user, crate::security::jail::shell(self, user, limits.shell))
                .map_err(internal("change the shell"))?;
        }
        enforce(self, uid, limits.quota_mb).map_err(internal("set the disk limit"))?;
        self.save(|s| {
            if let Some(a) = s.accounts.get_mut(user) {
                a.limits = limits;
                change(a);
            }
        })?;
        stats::apply_limit(self, user).map_err(internal("apply the traffic limit"))?;
        mail::refresh(self).map_err(internal("apply the limits to the account's mail"))
    }
}

impl<S: system::System> Panel<S> {
    /// Gives the kernel every account's limit, for those from before it could enforce them.
    pub fn apply_disk_limits(&self) {
        let mut inner = self.lock();
        if let Some(why) = inner.system.quota_problem() {
            return panelkeel_log::warn!("disk limits are not enforced: {why}");
        }
        let all: Vec<_> =
            inner.store.state.accounts.iter().map(|(u, a)| (u.clone(), a.uid, a.limits.quota_mb)).collect();
        for (user, uid, limit) in all {
            if let Err(e) = enforce(&mut inner, uid, limit) {
                panelkeel_log::error!("the disk limit of {user} could not be set: {e}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_enforcing_mounts_count() {
        let mounts = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/root rw,errors=remount-ro\n\
                      30 22 8:2 / /home rw,relatime shared:2 master:3 - ext4 /dev/sda2 rw,quota,usrquota\n\
                      31 22 8:3 / /srv rw - xfs /dev/sda3 rw,attr2,uqnoenforce\n\
                      32 22 8:4 / /a rw - xfs /dev/sda4 rw,usrquota,noquota\n\
                      33 22 0:40 / /b rw - overlay overlay rw,usrquota\n\
                      34 22 8:5 / /c rw - ext4 /dev/sda5 rw,usrjquota=aquota.user,jqfmt=vfsv1\n";
        assert_eq!(supported(mounts, "8:2").unwrap(), "/dev/sda2");
        assert_eq!(supported(mounts, "8:4").unwrap(), "/dev/sda4");
        assert_eq!(supported(mounts, "8:5").unwrap(), "/dev/sda5");
        for (number, why) in [("8:1", "without the option"), ("8:3", "without"), ("0:40", "overlay"), ("9:9", "list")] {
            assert!(supported(mounts, number).unwrap_err().contains(why), "{number}");
        }
        assert_eq!((blocks(Some(500)), blocks(None)), (512_000, 0));
    }
}
