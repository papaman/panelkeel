//! Started by the broker, as root, for one piece of work on one home directory.
//!
//! Arguments: the home directory and its user's id and group id. For a scan, also the socket of the virus scanner. The work
//! comes as a line on standard input, and the answer goes to standard output.

use anyhow::{Context, Result, bail, ensure};
use nix::sys::prctl::set_no_new_privs;
use nix::sys::resource::{Resource, setrlimit};
use nix::unistd::{Gid, Uid, chroot, fchdir, getresuid, setgroups, setresgid, setresuid};
use panelkeel_files::Home;
use panelkeel_proto::files::{Reply, Work, dav};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

/// Accounts below this user id belong to the system.
const MIN_ID: u32 = 1000;
const MOST_REQUEST: u64 = 16 << 20;

/// The names of user or group ids. They are gone once the home is the root directory.
fn names(path: &str) -> HashMap<u32, String> {
    let text = std::fs::read(path).unwrap_or_default();
    let text = String::from_utf8_lossy(&text);
    let entry = |l: &str| {
        let mut parts = l.split(':');
        let name = parts.next()?.to_owned();
        Some((parts.nth(1)?.parse().ok()?, name))
    };
    // The first name of an id counts.
    text.lines().rev().filter_map(entry).collect()
}

/// Gives up everything except this home and this user.
fn enter(home: &str, uid: u32, gid: u32) -> Result<()> {
    let flags = nix::fcntl::OFlag::O_DIRECTORY | nix::fcntl::OFlag::O_NOFOLLOW;
    let dir = OpenOptions::new().read(true).custom_flags(flags.bits()).open(home).context("opening the home")?;
    ensure!(uid >= MIN_ID && gid >= MIN_ID, "not an account's user");
    ensure!(dir.metadata()?.uid() == uid, "the home belongs to somebody else");
    // The directory that is open, so that nobody can exchange it meanwhile.
    fchdir(&dir)?;
    chroot(".")?;
    std::env::set_current_dir("/")?;
    setgroups(&[])?;
    let (user, group) = (Uid::from_raw(uid), Gid::from_raw(gid));
    setresgid(group, group, group)?;
    setresuid(user, user, user)?;
    set_no_new_privs()?;
    let now = getresuid()?;
    ensure!(now.real == user && now.effective == user && now.saved == user, "still another user");
    if setresuid(Uid::from_raw(0), Uid::from_raw(0), Uid::from_raw(0)).is_ok() {
        bail!("the way back is open");
    }
    setrlimit(Resource::RLIMIT_CORE, 0, 0)?;
    setrlimit(Resource::RLIMIT_AS, 1 << 30, 1 << 30)?;
    Ok(())
}

fn answer(to: &mut impl Write, reply: &std::result::Result<Reply, String>) -> Result<()> {
    let mut line = serde_json::to_vec(reply)?;
    line.push(b'\n');
    to.write_all(&line)?;
    Ok(to.flush()?)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (args, scanner) = args.split_at(args.len().min(3));
    let [home, uid, gid] = args else { bail!("the broker starts this program") };
    let (uid, gid) = (uid.parse()?, gid.parse()?);
    let work = Home {
        root: PathBuf::from("/"),
        shown: home.clone(),
        uid,
        zone: *chrono::Local::now().offset(),
        users: names("/etc/passwd"),
        groups: names("/etc/group"),
        // From inside the home it cannot be reached.
        scanner: scanner.first().and_then(|path| UnixStream::connect(path).ok()),
    };
    enter(home, uid, gid)?;
    nix::sys::stat::umask(nix::sys::stat::Mode::from_bits_truncate(0o022));

    let mut input = BufReader::new(io::stdin().lock());
    let mut line = Vec::new();
    input.by_ref().take(MOST_REQUEST).read_until(b'\n', &mut line)?;
    let request: Work = serde_json::from_slice(&line)?;
    drop(line);
    let mut output = io::stdout().lock();
    match request {
        Work::Receive => {
            answer(&mut output, &Ok(Reply::Done))?;
            answer(&mut output, &work.receive(input))
        }
        Work::Send { path } => match work.send(&path) {
            Ok((reply, mut file)) => {
                answer(&mut output, &Ok(reply))?;
                io::copy(&mut file, &mut output)?;
                Ok(())
            }
            Err(why) => answer(&mut output, &Err(why)),
        },
        Work::Dav(dav) if matches!(dav.act, dav::Act::Receive { .. }) => {
            let last = work.receive_dav(&dav, input, || answer(&mut output, &Ok(Reply::Dav(dav::Reply::Done(false)))));
            answer(&mut output, &Ok(Reply::Dav(last?)))
        }
        Work::Dav(dav) if matches!(dav.act, dav::Act::Send { .. }) => {
            let (reply, file) = work.send_dav(&dav);
            answer(&mut output, &Ok(Reply::Dav(reply)))?;
            if let Some(mut file) = file {
                io::copy(&mut file, &mut output)?;
            }
            Ok(())
        }
        other => answer(&mut output, &work.run(other)),
    }
}
