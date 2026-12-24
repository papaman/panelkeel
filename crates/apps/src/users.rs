//! The change from the service's user to a customer's. Both sides check it.

use panelkeel_proto::apps::Who;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// User ids below this belong to the system, and above it to nobody.
const ACCOUNTS: std::ops::Range<u32> = 1000..60000;

/// The broker's word is not enough: a wrong id would run a customer's code as somebody else.
pub fn check(who: &Who) -> io::Result<()> {
    check_in(who, &fs::read_to_string("/etc/passwd")?)
}

fn check_in(who: &Who, passwd: &str) -> io::Result<()> {
    let wanted = [who.user.as_str(), &who.uid.to_string(), &who.gid.to_string(), &who.home].map(str::to_owned);
    let known = passwd.lines().any(|line| {
        let f: Vec<&str> = line.split(':').collect();
        f.len() == 7 && [f[0], f[2], f[3], f[5]] == wanted.each_ref().map(String::as_str)
    });
    if known
        && ACCOUNTS.contains(&who.uid)
        && ACCOUNTS.contains(&who.gid)
        && panelkeel_proto::accounts::is_home(&who.home)
    {
        Ok(())
    } else {
        Err(io::Error::other("this is not the user of an account"))
    }
}

/// Settings of the service that programs with network access need too.
const PASSED_ON: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
    "GIT_SSL_CAINFO",
    "NODE_EXTRA_CA_CERTS",
    "PIP_CERT",
    "PANELKEEL_APPS_FILES",
    "PANELKEEL_WORDPRESS_VERSIONS",
];

/// The account with a user id.
pub fn find(uid: u32) -> io::Result<Who> {
    let passwd = fs::read_to_string("/etc/passwd")?;
    let found = passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (f.len() == 7 && f[2] == uid.to_string())
            .then(|| Some(Who { user: f[0].into(), uid, gid: f[3].parse().ok()?, home: f[5].into() }))?
    });
    found.ok_or_else(|| io::ErrorKind::NotFound.into())
}

/// This program again, as the customer. The caller connects its input and output.
pub fn become_user(who: &Who, mode: &str) -> io::Result<Command> {
    let program = std::env::current_exe()?;
    as_user(who, &[&program.to_string_lossy(), mode])
}

pub fn as_user(who: &Who, program: &[&str]) -> io::Result<Command> {
    check(who)?;
    // The service is not root, so the usual way (Rust's `uid`) would keep its
    // groups and its right to change users. setpriv takes both away.
    let mut command = Command::new("/usr/bin/setpriv");
    command
        .args(["--reuid", &who.uid.to_string(), "--regid", &who.gid.to_string(), "--clear-groups"])
        .args(["--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs", "--"])
        .args(program)
        .env_clear()
        .envs(PASSED_ON.iter().filter_map(|n| Some((n, std::env::var_os(n)?))))
        .env("PATH", "/usr/local/bin:/usr/bin:/bin")
        .env("LANG", "C.UTF-8")
        .env("HOME", &who.home)
        .env("USER", &who.user)
        .env("LOGNAME", &who.user)
        .current_dir("/")
        .stderr(Stdio::null());
    Ok(command)
}

/// The first thing that runs as the customer: there must be no way back.
pub fn check_changed() -> io::Result<PathBuf> {
    check_status(&fs::read_to_string("/proc/self/status")?)?;
    let home = std::env::var_os("HOME").map(PathBuf::from).ok_or(io::ErrorKind::NotFound)?;
    std::env::set_current_dir(&home)?;
    Ok(home)
}

fn check_status(status: &str) -> io::Result<()> {
    let field = |name: &str| status.lines().find_map(|l| l.strip_prefix(name)).map(str::split_whitespace);
    // Real, effective, saved and for files.
    let ids = |name| {
        let all: Vec<u32> = field(name)?.map_while(|v| v.parse().ok()).collect();
        (all.len() == 4 && all.iter().all(|i| *i == all[0] && ACCOUNTS.contains(i))).then_some(())
    };
    let none = |name| (field(name)?.collect::<String>().bytes().all(|b| b == b'0')).then_some(());
    let good = ids("Uid:")
        .and(ids("Gid:"))
        .and(field("Groups:").filter(|g| g.clone().next().is_none()).map(|_| ()))
        .and(none("CapInh:"))
        .and(none("CapPrm:"))
        .and(none("CapEff:"))
        .and(none("CapAmb:"));
    good.ok_or_else(|| io::Error::other("the change to the customer's user is not complete"))
}

/// The folder with the scripts that belong to this program.
pub fn files() -> PathBuf {
    std::env::var_os("PANELKEEL_APPS_FILES").map_or_else(|| Path::new("/usr/libexec/panelkeel/apps").into(), Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_accounts_are_accepted() {
        let passwd =
            "root:x:0:0:root:/root:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\nsys:x:999:999::/home/sys:/x\n";
        let who = |user: &str, uid, home: &str| Who { user: user.into(), uid, gid: uid, home: home.into() };
        assert!(check_in(&who("bob", 1001, "/home/bob"), passwd).is_ok());
        for bad in [who("root", 0, "/root"), who("sys", 999, "/home/sys"), who("bob", 0, "/home/bob")] {
            assert!(check_in(&bad, passwd).is_err());
        }
        assert!(check_in(&who("bob", 1001, "/home/eve"), passwd).is_err());
        assert!(check_in(&who("eve", 1001, "/home/bob"), passwd).is_err());
    }

    #[test]
    fn leftovers_of_the_service_are_noticed() {
        let status = |uid: &str, groups: &str, caps: &str| {
            format!(
                "Uid:\t{uid}\nGid:\t1001\t1001\t1001\t1001\nGroups:\t{groups}\nCapInh:\t0000\nCapPrm:\t{caps}\nCapEff:\t0000\nCapAmb:\t0000\n"
            )
        };
        assert!(check_status(&status("1001\t1001\t1001\t1001", " ", "0000")).is_ok());
        for bad in [
            status("1001\t1001\t0\t1001", "", "0000"),
            status("1001\t1001\t1001\t1001", "33", "0000"),
            status("1001\t1001\t1001\t1001", "", "00c0"),
            status("0\t0\t0\t0", "", "0000"),
            String::new(),
        ] {
            assert!(check_status(&bad).is_err(), "{bad}");
        }
    }
}
