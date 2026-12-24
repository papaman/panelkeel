//! Cron jobs. The crontab belongs to the customer, who can also change it with
//! `crontab`. So the panel keeps no copy, and leaves every line alone that it
//! was not asked about.

pub(crate) mod copy;

use crate::{Caller, FakeSystem, Inner, internal, record, reject, system, validate};
use panelkeel_proto::{Failure, cron::*};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::process::{Command, Stdio};

/// cron itself reads no longer commands.
const MOST_COMMAND: usize = 998;
const MOST_LINES: usize = 1000;

pub trait System {
    /// Nothing if the user has none.
    fn crontab(&self, user: &str) -> io::Result<Option<Vec<u8>>>;
    /// cron checks the text first. If it does not like it, the old one stays.
    fn set_crontab(&mut self, user: &str, text: &str) -> io::Result<()>;
    fn remove_crontab(&mut self, user: &str) -> io::Result<()>;
    /// What the user gave to `at` and `batch`, if this server has them.
    fn remove_later_jobs(&mut self, user: &str) -> io::Result<()>;
}

impl System for system::Linux {
    fn crontab(&self, user: &str) -> io::Result<Option<Vec<u8>>> {
        let args = ["-u", user, "-l"];
        let note = record::Command::new("crontab", &args);
        let out = Command::new("crontab")
            .args(args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LC_ALL", "C")
            .current_dir("/")
            .stdin(Stdio::null())
            .output()?;
        let why = String::from_utf8_lossy(&out.stderr);
        let none = why.contains("no crontab for");
        note.tool(out.status.success() || none, &why);
        match out.status.success() {
            true => Ok(Some(out.stdout)),
            false if none => Ok(None),
            false => Err(io::Error::other(why.trim().to_owned())),
        }
    }

    fn set_crontab(&mut self, user: &str, text: &str) -> io::Result<()> {
        system::run("crontab", ["-u", user, "-"], Some(text))
    }

    fn remove_crontab(&mut self, user: &str) -> io::Result<()> {
        system::run("crontab", ["-u", user, "-r"], None)
    }

    fn remove_later_jobs(&mut self, user: &str) -> io::Result<()> {
        let out = match Command::new("atq").env_clear().env("PATH", "/usr/bin:/bin").stdin(Stdio::null()).output() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            out => out?,
        };
        if !out.status.success() {
            return Err(io::Error::other(String::from_utf8_lossy(&out.stderr).trim().to_owned()));
        }
        let jobs = later_jobs(&String::from_utf8_lossy(&out.stdout), user);
        if jobs.is_empty() { Ok(()) } else { system::run("atrm", &jobs, None) }
    }
}

/// Crontabs by user.
#[derive(Default)]
pub struct Fake(pub BTreeMap<String, Vec<u8>>);

impl System for FakeSystem {
    fn crontab(&self, user: &str) -> io::Result<Option<Vec<u8>>> {
        Ok(self.cron.0.get(user).cloned())
    }
    fn set_crontab(&mut self, user: &str, text: &str) -> io::Result<()> {
        self.cron.0.insert(user.into(), text.into());
        Ok(())
    }
    fn remove_crontab(&mut self, user: &str) -> io::Result<()> {
        self.cron.0.remove(user);
        Ok(())
    }
    fn remove_later_jobs(&mut self, _: &str) -> io::Result<()> {
        Ok(())
    }
}

/// In the tests' system.
pub(crate) fn rename(system: &mut FakeSystem, from: &str, to: &str) {
    if let Some(text) = system.cron.0.remove(from) {
        system.cron.0.insert(to.into(), text);
    }
}

/// The numbers of a user's jobs. A line is the number, the time, the queue and the user.
fn later_jobs(list: &str, user: &str) -> Vec<String> {
    let mine = list.lines().filter(|l| l.split_whitespace().next_back() == Some(user));
    mine.filter_map(|l| l.split_whitespace().next()).filter(|n| n.parse::<u32>().is_ok()).map(String::from).collect()
}

const MONTHS: &[&str] = &["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const DAYS: &[&str] = &["sun", "mon", "tue", "wed", "thu", "fri", "sat"];

/// `*`, numbers, names, ranges, steps and lists of them, as crontab(5) says.
fn field(text: &str, from: u32, to: u32, names: &[&str]) -> bool {
    let number = |text: &str| {
        let name = names.iter().position(|n| n.eq_ignore_ascii_case(text)).map(|i| i as u32 + from);
        let digits = !text.is_empty() && text.len() <= 2 && text.bytes().all(|b| b.is_ascii_digit());
        name.or_else(|| digits.then(|| text.parse().ok()).flatten()).filter(|n| (from..=to).contains(n))
    };
    let part = |part: &str| {
        let (range, step) = part.split_once('/').map_or((part, None), |(r, s)| (r, Some(s)));
        let step = step.is_none_or(|s| {
            !s.is_empty() && s.len() <= 2 && s.bytes().all(|b| b.is_ascii_digit()) && s.bytes().any(|b| b != b'0')
        });
        step && match range.split_once('-') {
            Some((a, b)) => number(a).zip(number(b)).is_some_and(|(a, b)| a <= b),
            // A step needs something to step through.
            None => range == "*" || number(range).is_some() && !part.contains('/'),
        }
    };
    text.len() <= 200 && text.split(',').all(part)
}

fn check(job: &Job) -> Result<(), String> {
    let times = [
        ("minute", &job.minute, 0, 59, &[][..]),
        ("hour", &job.hour, 0, 23, &[]),
        ("day", &job.day, 1, 31, &[]),
        ("month", &job.month, 1, 12, MONTHS),
        ("weekday", &job.weekday, 0, 7, DAYS),
    ];
    for (name, text, from, to, names) in times {
        if !field(text, from, to, names) {
            return Err(format!(
                "“{name}” is not valid. Use *, numbers from {from} to {to}, ranges such as {from}-{to}, steps such as */2, or several with commas."
            ));
        }
    }
    let command = job.command.trim();
    if command.is_empty() {
        return Err("The command is missing.".into());
    }
    if command.chars().any(|c| c.is_control() && c != '\t') {
        return Err("The command must be one line.".into());
    }
    if command.len() > MOST_COMMAND {
        return Err(format!("The command is too long. cron reads {MOST_COMMAND} bytes at most. Put it in a script."));
    }
    Ok(())
}

fn written(job: &Job) -> String {
    let Job { minute, hour, day, month, weekday, command } = job;
    format!("{minute} {hour} {day} {month} {weekday} {}", command.trim())
}

/// Takes one word off, and what separates it from the next.
fn word(text: &str) -> (&str, &str) {
    let text = text.trim_start_matches([' ', '\t']);
    text.split_once([' ', '\t']).unwrap_or((text, ""))
}

fn understand(line: &str) -> What {
    let text = line.trim();
    if text.is_empty() || text.starts_with('#') {
        return What::Comment(text.into());
    }
    let mut words = [""; 5];
    let mut rest = text;
    for w in &mut words {
        (*w, rest) = word(rest);
    }
    let [minute, hour, day, month, weekday] = words.map(str::to_owned);
    let job = Job { minute, hour, day, month, weekday, command: rest.trim().into() };
    if check(&job).is_ok() {
        return What::Job(job);
    }
    if let Some((name, value)) = text.split_once('=') {
        let bare = |t: &str| {
            let t = t.trim();
            let quoted = |q: char| t.len() > 1 && t.starts_with(q) && t.ends_with(q);
            (if quoted('"') || quoted('\'') { &t[1..t.len() - 1] } else { t }).to_owned()
        };
        let name = bare(name);
        if !name.is_empty() && !name.contains([' ', '\t']) {
            return What::Variable { name, value: bare(value) };
        }
    }
    // Such as “@daily”, and times that only this server's cron understands.
    What::Other(text.into())
}

/// The lines, each with a key. Equal lines get different ones.
fn understood(text: &str) -> Vec<Line> {
    let mut seen: HashMap<&str, usize> = HashMap::new();
    let lines = text.lines().enumerate().map(|(i, line)| {
        let copy = seen.entry(line).or_default();
        *copy += 1;
        let hash = Sha256::digest(format!("{copy}\n{line}"));
        let key = hash.iter().take(16).map(|b| format!("{b:02x}")).collect();
        Line { line: i + 1, key, what: understand(line) }
    });
    lines.collect()
}

/// The index of a job's line.
fn find(lines: &[Line], at: &At) -> Result<usize, Failure> {
    let jobs = || lines.iter().filter(|l| matches!(l.what, What::Job(_)));
    let found = match at {
        At::Line(n) => jobs().find(|l| l.line == *n),
        At::Job(n) => n.checked_sub(1).and_then(|n| jobs().nth(n)),
        At::Key(key) => jobs().find(|l| l.key == *key),
    };
    match found {
        Some(line) => Ok(line.line - 1),
        None => reject("There is no such cron job. It may have changed in the meantime."),
    }
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    caller.may_use(&op.account)?;
    let user = p.account(&op.account)?;
    if user.suspension.is_some() {
        return reject("The account is suspended.");
    }
    let user = op.account;
    let old = match p.system.crontab(&user) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return reject("This server has no cron service."),
        old => old.map_err(internal("read the cron jobs"))?.unwrap_or_default(),
    };
    let known = String::from_utf8(old);
    let Ok(old) = known else {
        return reject("The crontab has characters that are not UTF-8. Change it with the command “crontab -e”.");
    };
    let mut lines: Vec<String> = old.lines().map(str::to_owned).collect();
    let now = understood(&old);
    let changed = match op.work {
        Work::List => return Ok(Reply::Lines(now)),
        Work::Add(job) => {
            check(&job).map_err(Failure::Rejected)?;
            if lines.len() >= MOST_LINES {
                return reject("There are too many lines in the crontab.");
            }
            lines.push(written(&job));
            Some(lines.len() - 1)
        }
        Work::Edit { at, job } => {
            check(&job).map_err(Failure::Rejected)?;
            let i = find(&now, &at)?;
            lines[i] = written(&job);
            Some(i)
        }
        Work::Remove(at) => {
            lines.remove(find(&now, &at)?);
            None
        }
        Work::Email(to) => {
            validate::email(&to).map_err(|_| Failure::Rejected("The email address is not valid.".into()))?;
            let line = format!("MAILTO=\"{to}\"");
            let is_it = |l: &Line| matches!(&l.what, What::Variable { name, .. } if name == "MAILTO");
            // It counts for the lines below it.
            match now.iter().position(is_it) {
                Some(i) => {
                    lines[i] = line;
                    Some(i)
                }
                None => {
                    lines.insert(0, line);
                    Some(0)
                }
            }
        }
    };
    let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
    p.system.set_crontab(&user, &text).map_err(internal("install the cron jobs"))?;
    Ok(Reply::Changed(changed.map(|i| understood(&text).swap_remove(i).key)))
}

/// For a user that is locked, has no program running and is about to go. Earlier, a program of
/// theirs could write a new crontab, and a later user with the same name would inherit it.
/// Suspension needs nothing: cron runs no jobs of an expired user.
pub(crate) fn forget(system: &mut impl System, user: &str) -> io::Result<()> {
    let crontab = match system.crontab(user) {
        Ok(None) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(Some(_)) => system.remove_crontab(user),
        Err(e) => Err(e),
    };
    crontab.and(system.remove_later_jobs(user))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(times: &str, command: &str) -> Job {
        let t: Vec<_> = times.split(' ').map(str::to_owned).collect();
        let [minute, hour, day, month, weekday] = t.try_into().unwrap();
        Job { minute, hour, day, month, weekday, command: command.into() }
    }

    #[test]
    fn times() {
        for good in
            ["* * * * *", "0 0 1 1 0", "*/5 0-23/2 1,15,20-31 jan-DEC mon-fri", "59 23 31 12 7", "00 07 * * Sun"]
        {
            assert_eq!(check(&job(good, "true")), Ok(()), "{good}");
        }
        for bad in ["60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "* * * * 8", "5-1 * * * *", "*/0 * * * *"] {
            assert!(check(&job(bad, "true")).is_err(), "{bad}");
        }
        for bad in ["", "-", "1-", "1,", "*/", "1/2", "+1", "@daily", "1\n", "a", "1;", "**", "100"] {
            assert!(!field(bad, 0, 59, &[]), "{bad:?}");
        }
    }

    #[test]
    fn only_the_users_later_jobs_go() {
        let list = "3\tThu Dec 24 01:00:00 2026 a alice\n12\tThu Dec 24 02:00:00 2026 b bob\n7\tFri Dec 25 01:00:00 2026 = alice\n";
        assert_eq!(later_jobs(list, "alice"), ["3", "7"]);
        assert!(later_jobs(list, "ali").is_empty());
    }

    #[test]
    fn commands_are_one_line() {
        for bad in ["", " ", "a\n* * * * * b", "a\rb", "a\0b", &"x".repeat(999)] {
            assert!(check(&job("* * * * *", bad)).is_err());
        }
    }

    #[test]
    fn lines_are_understood() {
        let text = "# hello\n\nMAILTO = \"a@b.example\"\n5 4\t* * mon  echo a=b  c\n@daily x\n5 4\t* * mon  echo a=b  c\nbroken\n";
        let lines = understood(text);
        assert!(matches!(&lines[0].what, What::Comment(c) if c == "# hello"));
        assert!(matches!(&lines[2].what, What::Variable { name, value } if name == "MAILTO" && value == "a@b.example"));
        assert!(matches!(&lines[3].what, What::Job(j) if *j == job("5 4 * * mon", "echo a=b  c")));
        assert!(matches!(&lines[4].what, What::Other(t) if t == "@daily x"));
        assert!(matches!(&lines[6].what, What::Other(_)));
        assert_ne!(lines[3].key, lines[5].key);
        assert_eq!(find(&lines, &At::Job(2)).unwrap(), 5);
        assert_eq!(find(&lines, &At::Line(4)).unwrap(), 3);
        for none in [At::Line(3), At::Line(0), At::Job(0), At::Job(3), At::Key(lines[4].key.clone())] {
            assert!(find(&lines, &none).is_err());
        }
    }
}
