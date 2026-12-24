//! Reaches other database servers for the broker, which has no network.
//!
//! systemd starts it for one errand from root, on standard input. It runs as a
//! user of its own without any rights. As a connection it only passes on what
//! both sides say; as an SSH client it runs one of the commands below.

use anyhow::{Context, bail, ensure};
use panelkeel_proto::link::{Answer, Command as Task, Errand, Login, Method, Ssh, pass_on};
use panelkeel_proto::{read_message, write_message};
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// Short, because the broker lets others wait meanwhile.
const PATIENCE: Duration = Duration::from_secs(5);
const MOST_OUTPUT: u64 = 1 << 16;
/// Names the file with the secret when `ssh` starts this program to ask for it.
const ASKED: &str = "PANELKEEL_LINK_SECRET";
/// What the command prints before it reads statements.
const READY: &str = "panelkeel-ready";
/// Comes between the password and the statements. A program that needed no password leaves it to be skipped.
const START: &str = "panelkeel-start";

fn main() -> anyhow::Result<()> {
    if let Some(path) = std::env::var_os(ASKED) {
        io::stdout().write_all(&fs::read(path)?)?;
        return Ok(());
    }
    let errand: Errand = read_message(io::stdin(), 1 << 17)?;
    match errand {
        Errand::Connect { host, port } => match reach(&host, port) {
            Ok(there) => {
                there.set_nodelay(true)?;
                write_message(io::stdout(), &Answer::Connected)?;
                pass_on(&UnixStream::from(io::stdin().as_fd().try_clone_to_owned()?), &there);
            }
            Err(e) => write_message(io::stdout(), &Answer::Problem(format!("{e:#}")))?,
        },
        Errand::Ssh(task) => {
            let answer = run(&task).unwrap_or_else(|e| Answer::Problem(format!("{e:#}")));
            write_message(io::stdout(), &answer)?;
        }
    }
    Ok(())
}

fn reach(host: &str, port: u16) -> anyhow::Result<TcpStream> {
    let mut last = None;
    for address in (host, port).to_socket_addrs().context("the name of the server has no address")?.take(3) {
        match TcpStream::connect_timeout(&address, PATIENCE) {
            Ok(there) => return Ok(there),
            Err(e) => last = Some(e),
        }
    }
    match last {
        Some(e) if e.kind() == io::ErrorKind::ConnectionRefused => bail!("nothing listens on port {port} there"),
        Some(e) if e.kind() == io::ErrorKind::TimedOut => bail!("no answer on port {port} there"),
        Some(e) => Err(e.into()),
        None => bail!("the name of the server has no address"),
    }
}

/// Finds the client, and reads statements only after it has said that it is ready.
const CLIENT: &str = "echo panelkeel-ready; \
while read -r line; do [ \"$line\" != panelkeel-start ] || break; done; \
client=$(command -v mariadb || command -v mysql) || { echo \"there is no client for the database server\" >&2; exit 1; }; \
exec \"$client\" --batch --skip-column-names";

/// The whole command line there. Nothing in it comes from a person.
fn command_line(task: &Ssh) -> String {
    let inner = CLIENT.replace('\'', r"'\''");
    match (&task.command, task.root.as_ref().map(|r| r.method)) {
        (Task::Address, _) => "echo \"$SSH_CONNECTION\"".into(),
        (Task::Sql(_), None) => format!("sh -c '{inner}'"),
        // Always asks, so that it is known what reads the first line.
        (Task::Sql(_), Some(Method::Sudo)) => format!("env LC_ALL=C sudo -k -H -S -p '' sh -c '{inner}'"),
        (Task::Sql(_), Some(Method::Su)) => {
            format!("env LC_ALL=C su - root -c 'exec sh -c '\\''{}'\\'''", inner.replace('\'', r"'\''"))
        }
    }
}

/// Deletes the folder with the secrets, whatever happens.
struct Folder(PathBuf);

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn private(path: &Path, text: &str) -> anyhow::Result<()> {
    OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?.write_all(text.as_bytes())?;
    Ok(())
}

fn run(task: &Ssh) -> anyhow::Result<Answer> {
    use std::os::unix::fs::DirBuilderExt;
    let folder = Folder(std::env::temp_dir().join(format!("panelkeel-link-{}", std::process::id())));
    fs::DirBuilder::new().mode(0o700).create(&folder.0).context("making a folder")?;
    // The broker has given up by then. systemd ends what this program started.
    let place = folder.0.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(58));
        let _ = fs::remove_dir_all(place);
        std::process::exit(1);
    });
    let at = |name: &str| folder.0.join(name);
    private(&at("known"), task.known.as_deref().unwrap_or_default())?;
    let mut ssh = Command::new("/usr/bin/ssh");
    ssh.env_clear().env("PATH", "/usr/bin:/bin").env("LC_ALL", "C").env("HOME", &folder.0);
    // No settings of this server, no terminal, nothing forwarded.
    ssh.args(["-F", "/dev/null", "-T", "-a", "-x", "-o", "ConnectTimeout=10", "-o", "NumberOfPasswordPrompts=1"]);
    ssh.args(["-o", "GlobalKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "UpdateHostKeys=no"]);
    ssh.args([
        "-o",
        if task.known.is_some() { "StrictHostKeyChecking=yes" } else { "StrictHostKeyChecking=accept-new" },
    ]);
    ssh.arg("-o").arg(format!("UserKnownHostsFile={}", at("known").display()));
    ssh.args(["-o", "HashKnownHosts=no", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=3"]);
    let secret = match &task.login {
        Login::Password(p) => {
            ssh.args(["-o", "PreferredAuthentications=password,keyboard-interactive", "-o", "PubkeyAuthentication=no"]);
            p
        }
        Login::Key { key, passphrase } => {
            private(&at("key"), &format!("{}\n", key.0.trim()))?;
            ssh.args(["-o", "PreferredAuthentications=publickey", "-o", "IdentitiesOnly=yes", "-i"]).arg(at("key"));
            passphrase
        }
    };
    private(&at("secret"), &format!("{}\n", secret.0))?;
    ssh.env("SSH_ASKPASS", std::env::current_exe()?).env("SSH_ASKPASS_REQUIRE", "force").env(ASKED, at("secret"));
    ssh.args(["-p", &task.port.to_string(), "-l", &task.user, "--", &task.host]).arg(command_line(task));
    ssh.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = ssh.spawn().context("starting ssh")?;
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let (Some(stdin), Some(stdout), Some(stderr)) = (stdin, stdout, stderr) else { bail!("ssh has no pipes") };
    let stdin = Arc::new(Mutex::new(Some(stdin)));
    let tell = |text: String| {
        if let Some(to) = stdin.lock().unwrap_or_else(PoisonError::into_inner).as_mut() {
            // A refusal ends the command, which the status below shows.
            let _ = to.write_all(text.as_bytes());
        }
    };
    let asked = stdin.clone();
    let errors = std::thread::spawn(move || {
        let (mut text, mut from) = (String::new(), BufReader::new(stderr.take(MOST_OUTPUT)));
        let mut from_here = 0;
        while from.read_line(&mut text).unwrap_or(0) > 0 {
            // `sudo` would wait for a better password.
            if text[from_here..].contains("try again") {
                asked.lock().unwrap_or_else(PoisonError::into_inner).take();
            }
            from_here = text.len();
        }
        text
    });
    let mut from = BufReader::new(stdout.take(MOST_OUTPUT));
    let mut output = String::new();
    if let Task::Sql(statements) = &task.command {
        if let Some(root) = &task.root {
            tell(format!("{}\n", root.password.0));
        }
        let mut line = String::new();
        // Before it, `su` may greet.
        while from.read_line(&mut line).unwrap_or(0) > 0 {
            if line.trim_end().ends_with(READY) {
                tell(format!("{START}\n{}\n", statements.0));
                break;
            }
            line.clear();
        }
    }
    stdin.lock().unwrap_or_else(PoisonError::into_inner).take();
    from.read_to_string(&mut output)?;
    let status = child.wait()?;
    let errors = errors.join().unwrap_or_default();
    if !status.success() {
        bail!("{}", why(&errors));
    }
    let key = fs::read_to_string(at("known"))?;
    ensure!(!key.trim().is_empty(), "the server's key is not known");
    let print = Command::new("/usr/bin/ssh-keygen").arg("-lf").arg(at("known")).env_clear().output()?;
    let print = String::from_utf8_lossy(&print.stdout).split_whitespace().nth(1).unwrap_or("unknown").to_owned();
    Ok(Answer::Ran { output: panelkeel_proto::Secret(output), key, fingerprint: print })
}

/// The last thing that was said, without what could be a statement: the client repeats those, and they hold a password.
fn why(errors: &str) -> String {
    let known = errors.lines().rev().map(str::trim).find(|l| !l.is_empty() && !l.starts_with("ERROR"));
    if let Some(sql) = errors.lines().find(|l| l.starts_with("ERROR")) {
        let code = sql.split([' ', '(', ':']).find(|w| w.parse::<u32>().is_ok()).unwrap_or("unknown");
        return match code {
            "1045" | "1698" => "the database server does not let its root user in without a password. \
                                Put the user and the password into /root/.my.cnf there, or enter the profile by hand"
                .into(),
            "2002" => "the database server does not run there".into(),
            _ => format!("the database server there reported error {code}"),
        };
    }
    match known {
        Some(l) if l.contains("Permission denied") => "SSH did not accept the user, the password or the key".into(),
        Some(l) if l.contains("incorrect password") || l.contains("Authentication failure") => {
            "the password for root was not accepted there".into()
        }
        Some(l) => l.chars().filter(|c| !c.is_control()).take(300).collect(),
        None => "the command failed there without a reason".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn bytes_go_both_ways_until_one_side_ends() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (mut mine, here) = UnixStream::pair().unwrap();
        let passing = std::thread::spawn(move || pass_on(&here, &reach("127.0.0.1", port).unwrap()));
        let (mut far, _) = listener.accept().unwrap();
        far.write_all(b"hello").unwrap();
        let mut five = [0; 5];
        mine.read_exact(&mut five).unwrap();
        assert_eq!(&five, b"hello");
        mine.write_all(b"again").unwrap();
        far.read_exact(&mut five).unwrap();
        assert_eq!(&five, b"again");
        drop(far);
        assert_eq!(mine.read(&mut five).unwrap(), 0);
        passing.join().unwrap();
        drop(listener);
        assert!(reach("127.0.0.1", port).unwrap_err().to_string().contains("nothing listens"));
    }

    #[test]
    fn errors_never_repeat_a_statement() {
        let said =
            "--------------\nCREATE USER x IDENTIFIED BY 'geheim'\n--------------\n\nERROR 1396 (HY000) at line 1: x\n";
        assert_eq!(why(said), "the database server there reported error 1396");
        assert!(why("x: Permission denied (password).").contains("SSH did not accept"));
    }
}
