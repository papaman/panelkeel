//! What all jobs and apps of one account may use together.
//!
//! With version 2 of control groups, each account gets a group below the
//! service's own, which systemd hands over (`Delegate=yes`). Without it, only
//! the number of processes is limited.

use rustix::process::{Resource, Rlimit, setrlimit};
use std::fs;
use std::io;
use std::path::PathBuf;
use std::sync::OnceLock;

/// Processes and threads of the account, also those that run elsewhere.
const PROCESSES: u64 = 300;
const MEMORY: &str = "1073741824";

/// The folder of the service's group, if limits can be set there.
static GROUP: OnceLock<Option<PathBuf>> = OnceLock::new();

/// Makes room for groups of accounts. Runs once, before anything is started.
pub fn prepare() {
    let made = own_group().and_then(|own| {
        // A group with processes of its own cannot limit groups below it.
        fs::create_dir_all(own.join("service"))?;
        fs::write(own.join("service/cgroup.procs"), std::process::id().to_string())?;
        fs::write(own.join("cgroup.subtree_control"), "+memory +pids")?;
        Ok(own)
    });
    if let Err(e) = &made {
        panelkeel_log::warn!("the memory of customers' apps is not limited: {e}");
    }
    let _ = GROUP.set(made.ok());
}

fn own_group() -> io::Result<PathBuf> {
    let text = fs::read_to_string("/proc/self/cgroup")?;
    let path = text.lines().find_map(|l| l.strip_prefix("0::")).unwrap_or("/");
    if path == "/" {
        return Err(io::Error::other("the service has no control group of its own"));
    }
    Ok(PathBuf::from(format!("/sys/fs/cgroup{path}")))
}

/// Puts a process into its account's group. It must wait until this is done.
pub fn confine(uid: u32, pid: u32) -> io::Result<()> {
    let Some(Some(own)) = GROUP.get() else { return Ok(()) };
    let group = own.join(format!("account-{uid}"));
    if !group.is_dir() {
        fs::create_dir(&group)?;
        fs::write(group.join("memory.max"), MEMORY)?;
        // Missing where the kernel does not count swap.
        let _ = fs::write(group.join("memory.swap.max"), "0");
        fs::write(group.join("pids.max"), PROCESSES.to_string())?;
    }
    fs::write(group.join("cgroup.procs"), pid.to_string())
}

/// How many processes of an account were ended because its memory was used up.
pub fn killed(uid: u32) -> Option<u64> {
    let own = GROUP.get()?.as_ref()?;
    let text = fs::read_to_string(own.join(format!("account-{uid}/memory.events"))).ok()?;
    text.lines().find_map(|l| l.strip_prefix("oom_kill "))?.trim().parse().ok()
}

/// Removes the group of an account with no processes left.
pub fn forget(uid: u32) {
    if let Some(Some(own)) = GROUP.get() {
        let _ = fs::remove_dir(own.join(format!("account-{uid}")));
    }
}

/// Limits that the customer's process sets for itself and everything it starts.
pub fn apply() -> io::Result<()> {
    let limit = |n| Rlimit { current: Some(n), maximum: Some(n) };
    // The kernel counts all processes of the user, so this holds for the account.
    setrlimit(Resource::Nproc, limit(PROCESSES))?;
    setrlimit(Resource::Nofile, limit(4096))?;
    setrlimit(Resource::Core, limit(0))?;
    // If memory runs out, these go before the server's own services.
    fs::write("/proc/self/oom_score_adj", "600")
}
