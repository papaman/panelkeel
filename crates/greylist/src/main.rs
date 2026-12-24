//! Lets mail from unknown mail servers wait: real ones try again, most
//! senders of spam do not.
//!
//! Exim asks with one line: `all` or `spf`, the address of the server, the
//! sender and the recipient, separated by tabs. The answer is `accept` or
//! `defer`. With `spf`, mail does not wait if the sender's domain allows it. Root
//! can ask for the entries. Which domains take part is Exim's business.

mod list;

use anyhow::Context;
use list::{List, now};
use panelkeel_proto::greylist::{Question, SETTINGS, Settings};
use panelkeel_proto::write_message;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const PATIENCE: Duration = Duration::from_secs(3);
/// Exim waits longer than this and `PATIENCE`.
const LOOK_UP: Duration = Duration::from_secs(6);
/// More than Exim's own limit of connections.
const MOST_AT_ONCE: usize = 256;
const MOST_LINE: u64 = 4096;
const SAVE_EVERY: Duration = Duration::from_secs(30);

fn locked(list: &Mutex<List>) -> MutexGuard<'_, List> {
    list.lock().unwrap_or_else(|e| e.into_inner())
}

fn main() -> anyhow::Result<()> {
    panelkeel_log::init("panelkeel-greylist");
    // systemd passes the socket as standard input. A path is for tests.
    let listener: UnixListener = match std::env::args_os().nth(1) {
        Some(path) => UnixListener::bind(path)?,
        None => rustix::io::dup(rustix::stdio::stdin())?.into(),
    };
    let path = |name: &str, default: &str| PathBuf::from(std::env::var_os(name).unwrap_or_else(|| default.into()));
    let settings = path("PANELKEEL_GREYLIST_SETTINGS", SETTINGS);
    let memory = path("PANELKEEL_GREYLIST_MEMORY", "/var/lib/panelkeel-greylist/entries.json");
    let list = Arc::new(Mutex::new(List::load(&memory).unwrap_or_else(|e| {
        panelkeel_log::error!("the remembered mail servers could not be read, so all are unknown again: {e}");
        List::default()
    })));
    let mut seen = None;
    follow(&settings, &mut seen, &list);
    {
        let list = list.clone();
        std::thread::spawn(move || keep(&settings, seen, &memory, &list));
    }
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(stream) => stream,
            Err(e) => {
                panelkeel_log::error!("no connection: {e}");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        // Without an answer Exim lets the mail in.
        if active.fetch_add(1, Ordering::Relaxed) >= MOST_AT_ONCE {
            active.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let (list, active) = (list.clone(), active.clone());
        std::thread::spawn(move || {
            if let Err(e) = answer(&stream, &list) {
                panelkeel_log::debug!("a question was not answered: {e}");
            }
            active.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}

/// Takes over the settings if the file is another one than last time.
fn follow(path: &Path, seen: &mut Option<(u64, i64, i64)>, list: &Mutex<List>) {
    let state = fs::metadata(path).ok().map(|m| (m.ino(), m.mtime(), m.mtime_nsec()));
    if state == *seen {
        return;
    }
    let read = || -> anyhow::Result<Settings> { Ok(serde_json::from_slice(&fs::read(path)?)?) };
    match read() {
        Ok(settings) => locked(list).settings = settings,
        Err(e) => panelkeel_log::error!("the settings could not be read, so the last ones stay: {e}"),
    }
    *seen = state;
}

fn keep(settings: &Path, mut seen: Option<(u64, i64, i64)>, memory: &Path, list: &Mutex<List>) {
    let (mut saved, mut purged) = (Instant::now(), Instant::now());
    loop {
        std::thread::sleep(Duration::from_secs(1));
        follow(settings, &mut seen, list);
        if purged.elapsed() >= Duration::from_secs(60 * u64::from(locked(list).settings.times.purge)) {
            locked(list).purge(now());
            purged = Instant::now();
        }
        if saved.elapsed() >= SAVE_EVERY {
            // Written without the lock, because Exim waits for it.
            let text = locked(list).changed();
            if let Some(text) = text
                && let Err(e) = save(memory, &text)
            {
                panelkeel_log::error!("the mail servers could not be remembered: {e:#}");
            }
            saved = Instant::now();
        }
    }
}

fn save(path: &Path, text: &[u8]) -> anyhow::Result<()> {
    let new = path.with_extension("new");
    fs::write(&new, text).context("writing")?;
    fs::rename(&new, path).context("replacing")
}

fn allowed(ip: IpAddr, from: &str) -> bool {
    let Some((_, domain)) = from.rsplit_once('@') else { return false };
    panelkeel_spf::dns::Servers::new(LOOK_UP).is_ok_and(|dns| panelkeel_spf::allows(domain, ip, &dns))
}

fn answer(mut stream: &UnixStream, list: &Mutex<List>) -> io::Result<()> {
    stream.set_read_timeout(Some(PATIENCE))?;
    stream.set_write_timeout(Some(PATIENCE))?;
    let mut line = String::new();
    BufReader::new(stream.take(MOST_LINE)).read_line(&mut line)?;
    let question = line.split_once('\t').filter(|(how, _)| ["all", "spf"].contains(how));
    if let Some((how, rest)) = question {
        let mut fields = rest.trim_end_matches(['\r', '\n']).split('\t');
        let (Some(Ok(ip)), Some(from), Some(to), None) =
            (fields.next().map(str::parse), fields.next(), fields.next(), fields.next())
        else {
            return Err(io::Error::other("not a question of the mail server"));
        };
        let known = locked(list).known(ip, from, to, now());
        // A statement of its own, so that nobody holds the lock while slow name servers are asked.
        let accept =
            known.unwrap_or_else(|| how == "spf" && allowed(ip, from) || locked(list).check(ip, from, to, now()));
        return stream.write_all(if accept { b"accept" } else { b"defer" });
    }
    // The entries tell who writes to whom.
    if !rustix::net::sockopt::socket_peercred(stream)?.uid.is_root() {
        return Err(io::Error::other("only root may ask this"));
    }
    let Question::Entries(most) = serde_json::from_str(&line)?;
    let entries = locked(list).entries(most);
    write_message(stream, &entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_question_gets_an_answer() {
        let list = Arc::new(Mutex::new(List::default()));
        let ask = |line: &str| {
            let (ours, theirs) = UnixStream::pair().unwrap();
            let list = list.clone();
            // In a thread of its own: once, two uses of the lock waited for each other.
            std::thread::spawn(move || answer(&theirs, &list));
            ours.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            (&ours).write_all(line.as_bytes()).unwrap();
            let mut text = String::new();
            (&ours).read_to_string(&mut text).unwrap();
            text
        };
        let question = "all\t203.0.113.1\ta@b.example\tc@d.example\n";
        assert_eq!((ask(question), ask(question)), ("defer".into(), "defer".into()));
        assert_eq!(ask("nonsense\n"), "");
    }
}
