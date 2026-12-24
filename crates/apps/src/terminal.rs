//! Shells in the browser.
//!
//! `terminals` is a service like the one for apps, but as a unit of its own:
//! the restricted shell builds a view of the server, which the service for
//! apps forbids to everything that it starts. For each terminal it starts this
//! program as the customer, with the connection as its input. Everything after
//! that runs with the customer's rights only: opening the terminal device,
//! passing bytes on, and the shell.

use crate::{limits, users};
use anyhow::Context;
use panelkeel_proto::terminal::{Answer, Ask, INPUT, RESIZE, SOCKET, Size};
use panelkeel_proto::write_message;
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::process::{Pid, Signal, ioctl_tiocsctty, kill_process_group, setsid};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::stdio::{dup2_stderr, dup2_stdout};
use rustix::termios::{Winsize, tcsetwinsize};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

const MOST: usize = 100;
const MOST_OF_ONE: usize = 5;
const LONGEST_ASK: usize = 4096;
const TOO_MANY: &str = "The account has too many terminals open. Close one first.";

type Open = Arc<Mutex<HashMap<u32, usize>>>;

fn lock(open: &Open) -> MutexGuard<'_, HashMap<u32, usize>> {
    open.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn serve() -> anyhow::Result<()> {
    panelkeel_log::init("terminal");
    if rustix::process::geteuid().is_root() {
        anyhow::bail!("this service must have a user of its own, not root");
    }
    limits::prepare();
    let socket = std::env::var_os("PANELKEEL_TERMINAL_SOCKET").map_or_else(|| SOCKET.into(), PathBuf::from);
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).context("opening the socket")?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    panelkeel_log::info!("listening on {}", socket.display());
    let open = Open::default();
    for stream in listener.incoming().flatten() {
        // The mode keeps others out already.
        if rustix::net::sockopt::socket_peercred(&stream).is_ok_and(|c| c.uid.is_root()) {
            let open = open.clone();
            std::thread::spawn(move || {
                if let Err(e) = answer(stream, &open) {
                    panelkeel_log::warn!("a terminal did not open: {e}");
                }
            });
        }
    }
    Ok(())
}

/// One byte at a time: what follows the line belongs to the terminal.
fn read_ask(mut from: impl Read) -> io::Result<Ask> {
    let mut line = Vec::new();
    let mut byte = [0];
    while line.len() < LONGEST_ASK {
        from.read_exact(&mut byte)?;
        if byte == *b"\n" {
            return Ok(serde_json::from_slice(&line)?);
        }
        line.push(byte[0]);
    }
    Err(ErrorKind::InvalidData.into())
}

fn answer(stream: UnixStream, open: &Open) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let Ask { who, size } = read_ask(&stream)?;
    users::check(&who)?;
    {
        let mut open = lock(open);
        let all: usize = open.values().sum();
        let mine = open.entry(who.uid).or_default();
        if *mine >= MOST_OF_ONE || all >= MOST {
            let why =
                if all >= MOST { "Too many terminals are open on this server. Try again later." } else { TOO_MANY };
            return write_message(&stream, &Answer::Err(why.into()));
        }
        *mine += 1;
    }
    let ended = run(stream, &who, size);
    let mut open = lock(open);
    if let Some(n) = open.get_mut(&who.uid) {
        *n -= 1;
    }
    open.retain(|_, n| *n > 0);
    // Fails while something of the customer still runs.
    if !open.contains_key(&who.uid) {
        limits::forget(who.uid);
    }
    ended
}

fn run(stream: UnixStream, who: &panelkeel_proto::apps::Who, size: Size) -> io::Result<()> {
    let size = size.sound();
    stream.set_read_timeout(None)?;
    stream.set_write_timeout(None)?;
    let mut command = users::become_user(who, "terminal")?;
    command.args([size.columns.to_string(), size.rows.to_string()]);
    command.stdin(OwnedFd::from(stream.try_clone()?)).stdout(Stdio::piped()).process_group(0);
    let mut child = command.spawn()?;
    drop(command);
    // It waits for the end of its output, so nothing escapes the limits.
    let go = child.stdout.take();
    if let Err(e) = limits::confine(who.uid, child.id()) {
        let _ = child.kill().and_then(|()| child.wait().map(|_| ()));
        return Err(e);
    }
    drop(go);
    panelkeel_log::info!("a terminal of {} is open", who.user);
    // The customer can change what this process does, but not keep it after the browser has gone.
    let mut gone = 0;
    while child.try_wait()?.is_none() {
        let mut other = [PollFd::new(&stream, PollFlags::empty())];
        let _ = poll(&mut other, Some(&Timespec { tv_sec: 1, tv_nsec: 0 }));
        if other[0].revents().contains(PollFlags::HUP) {
            gone += 1;
            std::thread::sleep(Duration::from_millis(100));
        }
        if gone == 50 {
            let _ = kill_process_group(Pid::from_child(&child), Signal::KILL);
        }
    }
    panelkeel_log::info!("a terminal of {} has ended", who.user);
    Ok(())
}

/// The program that signs the account in, as every other way to a shell uses it.
fn login_shell(uid: u32) -> io::Result<String> {
    let passwd = fs::read_to_string("/etc/passwd")?;
    let found = passwd.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        (f.len() == 7 && f[2] == uid.to_string()).then(|| f[6].to_owned())
    });
    // The list that also decides about FTP and su. A closed account's program is not in it.
    let known = fs::read_to_string("/etc/shells")?;
    found
        .filter(|shell| known.lines().any(|l| l == shell) && !shell.ends_with("/nologin"))
        .ok_or_else(|| io::Error::other("the account has no shell"))
}

/// The customer's side of one terminal: `terminal COLUMNS ROWS`, with the connection as its input.
pub fn main() {
    let stream = UnixStream::from(rustix::io::dup(rustix::stdio::stdin()).expect("an input"));
    match start(&stream) {
        Ok(()) => {}
        Err(e) => {
            // Shown in the terminal if it is open already, and otherwise as the answer to the request.
            let _ = (&stream).write_all(format!("\r\n{e}\r\n").as_bytes());
        }
    }
}

fn start(stream: &UnixStream) -> io::Result<()> {
    // Until the service has set the limits and closed the other end. Before that, nothing else may start.
    let out = rustix::stdio::stdout();
    let _ = poll(&mut [PollFd::new(&out, PollFlags::empty())], Some(&Timespec { tv_sec: 10, tv_nsec: 0 }));
    let ready = prepare();
    let answer: Answer = ready.as_ref().map(|_| ()).map_err(|e| {
        let text = e.to_string();
        if text.contains("no shell") {
            "The account has no shell.".into()
        } else {
            "The terminal could not be opened.".into()
        }
    });
    write_message(stream, &answer)?;
    let Ok((master, device, shell)) = ready else { return Ok(()) };
    let program = std::env::current_exe()?;
    let mut child = Command::new(program)
        .args(["shell", &shell])
        .env("TERM", "xterm-256color")
        .env("COLORTERM", "truecolor")
        .env("SHELL", &shell)
        .stdin(Stdio::from(device.try_clone()?))
        .stdout(Stdio::from(device.try_clone()?))
        .stderr(Stdio::from(device))
        .spawn()?;
    let output = {
        let (master, stream) = (master.try_clone()?, stream.try_clone()?);
        std::thread::spawn(move || {
            print(&master, &stream);
            // The browser went away, or every program that had the terminal ended.
            let _ = stream.shutdown(std::net::Shutdown::Both);
        })
    };
    let input = (master, stream.try_clone()?);
    std::thread::spawn(move || {
        let _ = type_in(&input.0, &input.1);
        // Closing the device tells its programs that the terminal is gone, as the end of a connection over SSH does.
        std::process::exit(0);
    });
    child.wait()?;
    // What it printed last. A program that it left behind can hold the device for longer.
    for _ in 0..20 {
        if output.is_finished() {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(())
}

type Ready = (File, File, String);

fn prepare() -> io::Result<Ready> {
    users::check_changed()?;
    limits::apply()?;
    let shell = login_shell(rustix::process::getuid().as_raw())?;
    let number = |at| std::env::args().nth(at).and_then(|a| a.parse().ok()).unwrap_or(24);
    // The device belongs to whoever opens it, so to the customer.
    let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY | OpenptFlags::CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let name = ptsname(&master, Vec::new())?;
    resize(&master, Size { columns: number(2), rows: number(3) })?;
    let device = rustix::fs::open(
        name,
        rustix::fs::OFlags::RDWR | rustix::fs::OFlags::NOCTTY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )?;
    Ok((File::from(master), File::from(device), shell))
}

fn resize(master: impl AsFd, size: Size) -> io::Result<()> {
    let size = size.sound();
    Ok(tcsetwinsize(master, Winsize { ws_row: size.rows, ws_col: size.columns, ws_xpixel: 0, ws_ypixel: 0 })?)
}

fn print(mut master: &File, mut stream: &UnixStream) {
    let mut space = [0; 16 * 1024];
    loop {
        let mut both = [PollFd::new(&master, PollFlags::IN), PollFd::new(&stream, PollFlags::empty())];
        match poll(&mut both, None) {
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return,
            Ok(_) => {}
        }
        if both[1].revents().intersects(PollFlags::HUP | PollFlags::ERR) {
            return;
        }
        // Fails when no program has the device any more.
        match master.read(&mut space) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if stream.write_all(&space[..n]).is_err() {
                    return;
                }
            }
        }
    }
}

/// Reads frames until the connection ends.
fn type_in(mut master: &File, stream: &UnixStream) -> io::Result<()> {
    let mut stream = io::BufReader::new(stream);
    loop {
        let mut head = [0; 3];
        stream.read_exact(&mut head)?;
        let mut rest = vec![0; u16::from_be_bytes([head[1], head[2]]).into()];
        stream.read_exact(&mut rest)?;
        match head[0] {
            INPUT => master.write_all(&rest)?,
            RESIZE => {
                if let Some(size) = Size::from_bytes(&rest) {
                    resize(master, size)?;
                }
            }
            _ => return Err(ErrorKind::InvalidData.into()),
        }
    }
}

/// Becomes the shell, with the device as its terminal: `shell PROGRAM`.
pub fn shell() -> anyhow::Result<()> {
    let program = std::env::args().nth(2).context("which program?")?;
    setsid()?;
    ioctl_tiocsctty(rustix::stdio::stdin())?;
    dup2_stdout(rustix::stdio::stdin())?;
    dup2_stderr(rustix::stdio::stdin())?;
    let name = program.rsplit('/').next().unwrap_or("sh");
    // The dash makes it a login shell. It also starts in the home directory, where `users::check_changed` went.
    Err(Command::new(&program).arg0(format!("-{name}")).exec().into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_after_the_line_is_read() {
        let line = r#"{"who":{"user":"bob","uid":1001,"gid":1001,"home":"/home/bob"},"size":{"columns":80,"rows":24}}"#;
        let text = format!("{line}\nrest");
        let mut from = text.as_bytes();
        assert_eq!(read_ask(&mut from).unwrap().who.user, "bob");
        assert_eq!(from, b"rest");
        assert!(read_ask(&b"{}\n"[..]).is_err());
        assert!(read_ask(&[b' '; 5000][..]).is_err());
    }
}
