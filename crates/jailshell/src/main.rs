//! The login shell of customers: bash in a view of the server that holds only
//! their own home directory, the installed programs and a few settings.
//!
//! It runs with the customer's own rights and gives none, so a mistake here
//! can only show more than intended. bubblewrap builds the view.

use rustix::fs::{MemfdFlags, memfd_create};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Seek, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitCode};

/// Settings that programs need. Everything else in /etc stays out of sight,
/// such as the lists of other accounts and their domains.
const SETTINGS: &[&str] = &[
    "alternatives",
    "bash.bashrc",
    "bash_completion.d",
    "bashrc",
    "ca-certificates",
    "ca-certificates.conf",
    "crypto-policies",
    "debian_version",
    "environment",
    "gai.conf",
    "gitconfig",
    "host.conf",
    "hostname",
    "hosts",
    "inputrc",
    "ld.so.cache",
    "ld.so.conf",
    "ld.so.conf.d",
    "locale.alias",
    "locale.conf",
    "localtime",
    "lsb-release",
    "machine-id",
    "magic",
    "mime.types",
    "my.cnf",
    "my.cnf.d",
    "mysql",
    "nanorc",
    "networks",
    "nsswitch.conf",
    "os-release",
    "perl",
    "pki/ca-trust",
    "pki/tls/cert.pem",
    "pki/tls/certs",
    "pki/tls/openssl.cnf",
    "profile",
    "profile.d",
    "protocols",
    "python3",
    "redhat-release",
    "rpc",
    "services",
    "shells",
    "ssh/ssh_config",
    "ssh/ssh_config.d",
    "ssl/certs",
    "ssl/openssl.cnf",
    "terminfo",
    "timezone",
    "vim",
    "wgetrc",
];
/// Without the variables that a shell sets anew.
const KEPT: &[&str] =
    &["TERM", "LANG", "LANGUAGE", "TZ", "COLORTERM", "SSH_CLIENT", "SSH_CONNECTION", "SSH_TTY", "SSH_ORIGINAL_COMMAND"];

struct Me {
    name: String,
    uid: u32,
    gid: u32,
    home: String,
}

fn me() -> io::Result<Me> {
    let uid = rustix::process::getuid().as_raw();
    let text = fs::read_to_string("/etc/passwd")?;
    let found = text.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        let (own, gid) = (f.get(2)?.parse::<u32>().ok()?, f.get(3)?.parse().ok()?);
        (own == uid).then(|| Me { name: f[0].into(), uid, gid, home: f.get(5).copied().unwrap_or_default().into() })
    });
    let me = found.ok_or_else(|| io::Error::other("this user is not in /etc/passwd"))?;
    // `/home`, or a disk beside it, such as `/home2`.
    let places = me.home.strip_prefix("/home").and_then(|r| r.split_once('/')).is_some_and(|(disk, name)| {
        disk.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            && !name.is_empty()
            && !name.contains("..")
    });
    if uid == 0 || !places || !Path::new(&me.home).is_dir() {
        return Err(io::Error::other("this shell is only for accounts with a home directory"));
    }
    Ok(me)
}

/// A file that exists only for the shell. It must stay open when bubblewrap starts.
fn file(text: &str) -> io::Result<OwnedFd> {
    let mut file = fs::File::from(memfd_create("settings", MemfdFlags::empty())?);
    file.write_all(text.as_bytes())?;
    file.rewind()?;
    Ok(file.into())
}

fn view(me: &Me, files: &[(&str, &OwnedFd)]) -> Vec<OsString> {
    let mut all: Vec<OsString> = Vec::new();
    let mut add = |parts: &[&str]| all.extend(parts.iter().map(OsString::from));
    // The network stays, for programs like git. The kernel still knows the
    // user, so the panel's socket and the files on disk work as outside.
    add(&["--unshare-user", "--unshare-ipc", "--unshare-pid", "--unshare-uts", "--unshare-cgroup-try"]);
    // So that nobody inside gets the parts of the kernel that only a namespace of one's own opens.
    // AlmaLinux 9 has a bubblewrap without it. The view is the same there.
    if Command::new("/usr/bin/bwrap")
        .arg("--help")
        .output()
        .is_ok_and(|o| [o.stdout, o.stderr].iter().any(|t| String::from_utf8_lossy(t).contains("--disable-userns")))
    {
        add(&["--disable-userns"]);
    }
    add(&["--die-with-parent", "--ro-bind", "/usr", "/usr"]);
    for name in ["bin", "sbin", "lib", "lib32", "lib64"] {
        let path = format!("/{name}");
        match fs::read_link(&path) {
            Ok(to) => add(&["--symlink", &to.to_string_lossy(), &path]),
            Err(_) => add(&["--ro-bind-try", &path, &path]),
        }
    }
    add(&["--proc", "/proc", "--dev", "/dev"]);
    for name in SETTINGS {
        let path = format!("/etc/{name}");
        // Some are links to places that the view does not have.
        if let Ok(real) = fs::canonicalize(&path) {
            add(&["--ro-bind-try", &real.to_string_lossy(), &path]);
        }
    }
    // Not all of it: the settings of the web server's PHP name every account.
    for version in fs::read_dir("/etc/php").into_iter().flatten().flatten() {
        for part in ["cli", "mods-available"] {
            let path = version.path().join(part).to_string_lossy().into_owned();
            add(&["--ro-bind-try", &path, &path]);
        }
    }
    if let Ok(real) = fs::canonicalize("/etc/resolv.conf") {
        add(&["--ro-bind-try", &real.to_string_lossy(), "/etc/resolv.conf"]);
    }
    for (path, fd) in files {
        add(&["--ro-bind-data", &fd.as_raw_fd().to_string(), path]);
    }
    // The panel's own command and the database server.
    add(&[
        "--dir",
        "/run",
        "--ro-bind-try",
        "/run/panelkeel",
        "/run/panelkeel",
        "--ro-bind-try",
        "/run/mysqld",
        "/run/mysqld",
    ]);
    // Only the socket itself, where it is among the databases.
    let socket = panelkeel_places::here().mariadb_socket;
    if !socket.starts_with("/run/") {
        add(&["--ro-bind-try", socket, socket]);
    }
    add(&["--ro-bind-try", "/etc/php.d", "/etc/php.d", "--ro-bind-try", "/etc/php.ini", "/etc/php.ini"]);
    add(&["--symlink", "/run", "/var/run", "--dir", "/var/tmp"]);
    add(&["--bind", &me.home, &me.home]);
    // In the home directory, so that the disk limit counts it.
    let tmp = format!("{}/tmp", me.home);
    if fs::symlink_metadata(&tmp).is_ok_and(|m| m.is_dir()) {
        add(&["--bind", &tmp, "/tmp"]);
    } else {
        add(&["--tmpfs", "/tmp"]);
    }
    add(&["--remount-ro", "/", "--chdir", &me.home, "--clearenv"]);
    for (name, value) in [
        ("HOME", me.home.as_str()),
        ("USER", &me.name),
        ("LOGNAME", &me.name),
        ("SHELL", "/bin/bash"),
        ("PATH", "/usr/local/bin:/usr/bin:/bin:/usr/local/games:/usr/games"),
    ] {
        add(&["--setenv", name, value]);
    }
    for (name, value) in std::env::vars() {
        if KEPT.contains(&name.as_str()) || name.starts_with("LC_") {
            add(&["--setenv", &name, &value]);
        }
    }
    all
}

fn start() -> io::Result<()> {
    let me = me()?;
    let args: Vec<OsString> = std::env::args_os().collect();
    let shell: Vec<OsString> = match args.get(1).and_then(|a| a.to_str()) {
        None | Some("-l" | "--login" | "-i") => vec!["/bin/bash".into(), "--login".into()],
        // How a server for SSH runs a command, a file transfer or a script.
        Some("-c") if args.len() == 3 => vec!["/bin/bash".into(), "-c".into(), args[2].clone()],
        _ => return Err(io::Error::other("use it without arguments, or with -c and a command")),
    };
    let users = format!(
        "root:x:0:0:root:/root:/usr/sbin/nologin\n{0}:x:{1}:{2}::{3}:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n",
        me.name, me.uid, me.gid, me.home
    );
    let groups = format!("root:x:0:\n{}:x:{}:\nnogroup:x:65534:\n", me.name, me.gid);
    let (users, groups) = (file(&users)?, file(&groups)?);
    let view = view(&me, &[("/etc/passwd", &users), ("/etc/group", &groups)]);
    // Returns only if it did not start.
    Err(Command::new("/usr/bin/bwrap").args(view).arg("--").args(shell).env_clear().exec())
}

fn main() -> ExitCode {
    if let Err(e) = start() {
        eprintln!("jailshell: {e}");
    }
    ExitCode::FAILURE
}
