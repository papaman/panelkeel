use crate::{Done, Job, LONGEST, MOST_OUTPUT, Stopped, trusted_program};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{MemfdFlags, memfd_create};
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long a program that ended may leave its output open to others that it started.
const GRACE: Duration = Duration::from_millis(300);
/// Accounts begin here. System users have no hooks and no pages.
const MIN_UID: u32 = 1000;

/// Runs one program to its end.
pub fn run(job: &Job, input: &[u8]) -> io::Result<Done> {
    let program = trusted_program(&job.program)?;
    if job.user.is_some_and(|u| u.uid < MIN_UID || u.gid == 0) {
        return Err(io::Error::other("not the user of an account"));
    }
    let mut command = Command::new(program);
    // The name it was called by, which some programs look at.
    command.arg0(&job.program);
    command.args(&job.args).env_clear().envs(&job.env).current_dir(&job.folder);
    command.stdin(whole(input)?).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    if let Some(user) = job.user {
        // The standard library also gives up root's other groups with these.
        command.gid(user.gid).uid(user.uid);
    }
    let mut child = command.spawn()?;
    let group = Pid::from_child(&child);
    let (over, ends_with_child) = io::pipe()?;
    std::thread::spawn(move || {
        // The process stays until `child.wait`, so its number cannot go to another one meanwhile.
        while waitid(WaitId::Pid(group), WaitIdOptions::EXITED | WaitIdOptions::NOWAIT)
            .is_err_and(|e| e == rustix::io::Errno::INTR)
        {}
        drop(ends_with_child);
    });

    let most = job.most_output.min(MOST_OUTPUT) as usize;
    let mut until = Instant::now() + job.time_limit.min(LONGEST);
    let mut stopped = None;
    let mut ended = false;
    let (mut stdout, mut stderr) = (child.stdout.take(), child.stderr.take());
    let (mut output, mut errors) = (Vec::new(), Vec::new());
    while !ended || stdout.is_some() || stderr.is_some() {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            if ended {
                break;
            }
            stopped = stopped.or(Some(Stopped::TimeLimit));
            let _ = kill_process_group(group, Signal::KILL);
            until = Instant::now() + Duration::from_secs(5);
            continue;
        }
        let mut fds = Vec::with_capacity(3);
        // A closed end is always ready, so it must not be asked again.
        if !ended {
            fds.push((0, PollFd::new(&over, PollFlags::IN)));
        }
        fds.extend(stdout.as_ref().map(|p| (1, PollFd::new(p, PollFlags::IN))));
        fds.extend(stderr.as_ref().map(|p| (2, PollFd::new(p, PollFlags::IN))));
        let (names, mut fds): (Vec<_>, Vec<_>) = fds.into_iter().unzip();
        let wait = Timespec { tv_sec: left.as_secs() as i64, tv_nsec: left.subsec_nanos().into() };
        match poll(&mut fds, Some(&wait)) {
            Ok(_) | Err(rustix::io::Errno::INTR) => {}
            Err(e) => return Err(e.into()),
        }
        let ready: Vec<_> = names.into_iter().zip(&fds).filter(|(_, f)| !f.revents().is_empty()).map(|r| r.0).collect();
        let mut full = false;
        for name in ready {
            match name {
                0 => {
                    ended = true;
                    until = until.min(Instant::now() + GRACE);
                }
                1 => full |= more(&mut stdout, &mut output, most)?,
                _ => full |= more(&mut stderr, &mut errors, most)?,
            }
        }
        if full && stopped.is_none() {
            stopped = Some(Stopped::TooMuchOutput);
            let _ = kill_process_group(group, Signal::KILL);
        }
    }
    Ok(Done { code: child.wait()?.code(), stopped, output, errors })
}

/// Reads once. True if there is more than allowed.
fn more(pipe: &mut Option<impl Read>, to: &mut Vec<u8>, most: usize) -> io::Result<bool> {
    let mut piece = [0; 65536];
    let n = match pipe.as_mut().map_or(Ok(0), |p| p.read(&mut piece)) {
        Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(false),
        other => other?,
    };
    if n == 0 {
        *pipe = None;
    }
    let room = most - to.len();
    to.extend_from_slice(&piece[..n.min(room)]);
    Ok(n > room)
}

/// Not a pipe: the documented examples read what is there at once and do not wait for more.
fn whole(input: &[u8]) -> io::Result<File> {
    let mut file = File::from(memfd_create("input", MemfdFlags::CLOEXEC)?);
    file.write_all(input)?;
    file.rewind()?;
    Ok(file)
}
