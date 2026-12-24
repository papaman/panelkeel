//! Mail from unknown senders waits until they confirm that they wrote it.
//!
//! Runs as the account whose mailbox it is, so all it can touch is theirs.
//! Messages that may go on are given back to Exim, which then does with them
//! what it does with any mail: filters, forwarders, automatic answers.

mod message;
mod rules;
mod templates;

use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Local};
use message::{Headers, is_address, plain};
use panelkeel_proto::verify::*;
use regex::Regex;
use rustix::fs::{FlockOperation, flock};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, SystemTime};

/// So that a flood of forged senders does not make this server a sender of spam.
const MOST_ANSWERS: usize = 200;
const DAY: i64 = 86400;
/// Undelivered mail that waits here is no longer in Exim's hands, so it must not grow without end.
const MOST_WAITING: usize = 5000;
/// Mail with this score gets no answer, as with automatic answers.
const SPAM: f64 = 5.0;
const MOST_FORWARDERS: usize = 50;
/// Longer ones are cut. Exim takes a megabyte.
const MOST_HEADERS: u64 = 256 << 10;

static ID: LazyLock<Regex> = LazyLock::new(|| Regex::new("verify#([a-z0-9]{24})(?:[^a-z0-9]|$)").expect("a constant"));

pub struct Mailbox {
    dir: PathBuf,
    /// `box@domain`; for the main mailbox, the account's name and this server's.
    address: String,
    /// Another one in tests.
    pub exim: PathBuf,
    /// Exim only puts the mail into its queue. The broker has no network.
    queue_only: bool,
}

/// One message that waits: its envelope's sender, and its headers.
struct Known {
    sender: String,
    headers: Headers,
}

impl Known {
    /// Who gets answers. Bounces have no sender, and then the message has to say.
    fn person(&self) -> String {
        if self.sender.is_empty() { self.headers.from().unwrap_or_default() } else { self.sender.clone() }
    }
}

fn now() -> i64 {
    Local::now().timestamp()
}

fn random() -> Result<String> {
    let mut bytes = [0; 24];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("no random numbers: {e}"))?;
    // 32 letters, so each byte has the same chance for all of them.
    Ok(bytes.iter().map(|b| char::from(b"abcdefghijkmnpqrstuvwxyz23456789"[usize::from(b % 32)])).collect())
}

fn day(time: i64) -> String {
    let time: DateTime<Local> = DateTime::from_timestamp(time, 0).unwrap_or_default().into();
    time.format("%m-%d-%Y").to_string()
}

impl Mailbox {
    /// `main` is for the mailbox of the account itself.
    pub fn new(home: &Path, address: &str, main: bool, queue_only: bool) -> Result<Self> {
        let (local, domain) = address.rsplit_once('@').context("not an address")?;
        for part in [local, domain] {
            ensure!(!part.is_empty() && !part.starts_with('.') && !part.contains(['/', '\0']), "not an address");
        }
        let etc = home.join("etc");
        // Documented for addresses. Undocumented for the main mailbox.
        // It is without the account's name, which can change when an archive is restored.
        let own = if main { etc } else { etc.join(domain).join(local) };
        Ok(Self {
            dir: own.join("boxtrapper"),
            address: address.into(),
            exim: panelkeel_places::here().exim.into(),
            queue_only,
        })
    }

    fn enter(&self) -> Result<File> {
        for dir in ["queue", "log", "forms"] {
            fs::create_dir_all(self.dir.join(dir))?;
        }
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))?;
        let lock = File::create(self.dir.join("lock"))?;
        flock(&lock, FlockOperation::LockExclusive)?;
        Ok(lock)
    }

    fn save(&self, name: &str, text: &str) -> Result<()> {
        let new = self.dir.join(format!("{name}.new"));
        fs::write(&new, text)?;
        Ok(fs::rename(&new, self.dir.join(name))?)
    }

    fn read(&self, name: &str) -> Result<Option<String>> {
        match fs::read_to_string(self.dir.join(name)) {
            Ok(text) => Ok(Some(text)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn lines(&self, name: &str) -> Result<Vec<String>> {
        let text = self.read(name)?.unwrap_or_default();
        Ok(text.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
    }

    fn log(&self, text: &str) {
        let path = self.dir.join("log").join(format!("{}.log", day(now())));
        let line = format!("{} {}\n", Local::now().format("%H:%M:%S"), plain(text));
        // Mail matters more than its log.
        let _ =
            fs::OpenOptions::new().create(true).append(true).open(path).and_then(|mut f| f.write_all(line.as_bytes()));
    }

    fn settings(&self) -> Result<Settings> {
        let mut s: Settings =
            self.read("settings.json")?.map_or_else(|| Ok(Settings::default()), |t| serde_json::from_str(&t))?;
        if s.from_addresses.is_empty() {
            s.from_addresses.push(self.address.clone());
        }
        Ok(s)
    }

    /// Deletes what is older than the owner wants to keep.
    fn tidy(&self, s: &Settings) -> Result<()> {
        let old = SystemTime::now() - Duration::from_secs(u64::from(s.queue_days.max(1)) * DAY as u64);
        for dir in ["queue", "log"] {
            for entry in fs::read_dir(self.dir.join(dir))?.flatten() {
                if entry.metadata().and_then(|m| m.modified()).is_ok_and(|t| t < old) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
        Ok(())
    }

    // ---- lists ----

    fn file(list: List) -> &'static str {
        match list {
            List::Allow => "white-list.txt",
            List::Block => "black-list.txt",
            List::Ignore => "ignore-list.txt",
        }
    }

    fn fits(&self, list: List, m: &Known) -> Result<bool> {
        Ok(rules::any_fits(&self.lines(Self::file(list))?, &m.sender, &m.headers))
    }

    fn add(&self, list: List, addresses: &[String]) -> Result<()> {
        let mut lines = self.lines(Self::file(list))?;
        let mut known: BTreeSet<String> = lines.iter().cloned().collect();
        for address in addresses.iter().filter(|a| is_address(a) && **a != self.address) {
            let rule = rules::for_address(address);
            if known.insert(rule.clone()) {
                lines.push(rule);
            }
        }
        // A full list keeps what it has: the owner's own rules are the older ones.
        lines.truncate(rules::MOST_RULES);
        self.save(Self::file(list), &(lines.join("\n") + "\n"))
    }

    // ---- sending ----

    /// Exim reads a file from an open place in it.
    fn exim(&self, sender: Option<&str>, to: &[String], head: &str, body: impl Read) -> Result<()> {
        let mut c = Command::new(&self.exim);
        c.args(["-i", if self.queue_only { "-odq" } else { "-odb" }]);
        if let Some(sender) = sender {
            c.arg("-f").arg(if sender.is_empty() { "<>" } else { sender });
        }
        c.arg("--").args(to).env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        let mut child = c.stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn().context("exim")?;
        let mut pipe = child.stdin.take().context("no pipe")?;
        let mut body = body;
        let sent = pipe.write_all(head.as_bytes()).and_then(|()| io::copy(&mut body, &mut pipe));
        drop(pipe);
        let out = child.wait_with_output()?;
        if !out.status.success() {
            bail!("the mail server refused the message: {}", plain(&String::from_utf8_lossy(&out.stderr)));
        }
        // One that takes the message without reading it all is not a real mail server.
        sent.map(|_| ()).or_else(|e| if e.kind() == io::ErrorKind::BrokenPipe { Ok(()) } else { Err(e.into()) })
    }

    fn deliver(&self, name: &str, m: &Known) -> Result<()> {
        let body = self.open(name)?.1;
        // Exim believes this header only from the owner of the mailbox, and removes it.
        let folder = m.headers.get("x-panelkeel-folder").filter(|f| is_folder(f)).unwrap_or_default();
        let (local, domain) = self.address.split_once('@').context("not an address")?;
        let to = format!("{local}{folder}@{domain}");
        let head = format!("X-PanelKeel-Checked: <{}>\n", if is_address(&m.sender) { &m.sender } else { "" });
        self.exim(None, &[to], &head, body)?;
        fs::remove_file(self.dir.join("queue").join(name))?;
        Ok(())
    }

    /// Copies for the forward list. A copy that cannot be sent does not hold back the message itself.
    fn forward(&self, name: &str, m: &Known) -> Result<()> {
        let to = self.lines("forward-list.txt")?;
        if to.is_empty() || m.headers.get("x-loop").is_some_and(|l| l == self.address) {
            return Ok(());
        }
        let body = self.open(name)?.1;
        if let Err(e) = self.exim(Some(&self.address), &to, &format!("X-Loop: {}\n", self.address), body) {
            self.log(&format!("not forwarded: {e}"));
        }
        Ok(())
    }

    /// Whether this message is one to answer, for the first time in a day.
    fn may_answer(&self, m: &Known) -> Result<bool> {
        let name = m.sender.split('@').next().unwrap_or_default();
        let nobody = ["mailer-daemon", "postmaster", "noreply", "no-reply", "daemon", "listmaster"].contains(&name)
            || ["-request", "-bounces", "-owner"].iter().any(|e| name.ends_with(e))
            || name.starts_with("owner-");
        let spam = m.headers.is_spam() || m.headers.spam_score().is_some_and(|s| s >= SPAM);
        if !is_address(&m.sender) || m.sender == self.address || nobody || spam || m.headers.automatic() {
            return Ok(false);
        }
        let mut answered: BTreeMap<String, i64> =
            self.read("answered.json")?.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        answered.retain(|_, time| *time > now() - DAY);
        if answered.len() >= MOST_ANSWERS || answered.contains_key(&m.sender) {
            return Ok(false);
        }
        answered.insert(m.sender.clone(), now());
        self.save("answered.json", &serde_json::to_string(&answered)?)?;
        Ok(true)
    }

    fn answer(&self, t: Template, s: &Settings, m: &Known, id: &str) {
        let send = || -> Result<()> {
            let text = self.read(&format!("forms/{}", templates::file(t)))?;
            let from = s.from_addresses.first().unwrap_or(&self.address);
            let text = templates::write(
                text.as_deref().unwrap_or(templates::default(t)),
                &templates::Values {
                    to: &m.sender,
                    from,
                    from_name: &s.from_name,
                    account: self.address.split('@').next().unwrap_or_default(),
                    id,
                    about: &m.headers,
                },
            );
            // Without a sender, so that nothing comes back if the address does not exist.
            self.exim(Some(""), std::slice::from_ref(&m.sender), &text, io::empty())
        };
        if let Err(e) = send() {
            self.log(&format!("could not write to {}: {e}", m.sender));
        }
    }

    // ---- mail that arrives ----

    /// A message from Exim. An error means that Exim keeps it and tries again.
    /// `folder` is what the sender wrote behind the name of the mailbox, like `+shop`.
    pub fn receive(&self, sender: &str, folder: &str, message: impl Read) -> Result<()> {
        let _lock = self.enter()?;
        let s = self.settings()?;
        self.tidy(&s)?;
        ensure!(self.waiting()?.len() < MOST_WAITING, "too many messages are waiting");
        let id = random()?;
        let name = format!("{id}.msg");
        let sender = sender.to_ascii_lowercase();
        let path = self.dir.join("queue").join(&name);
        let mut file = File::create(&path)?;
        let folder = if is_folder(folder) { format!("{FOLDER}: {folder}\n") } else { String::new() };
        let stored = write!(
            file,
            "From {} {}\n{folder}",
            if sender.is_empty() { "<>" } else { &sender },
            Local::now().format("%a %b %d %H:%M:%S %Y")
        )
        .and_then(|()| io::copy(&mut { message }, &mut file))
        .and_then(|_| file.sync_all());
        let done = stored.map_err(Into::into).and_then(|()| self.judge(&s, &id, &name));
        if done.is_err() {
            // Exim still has it.
            let _ = fs::remove_file(&path);
        }
        done
    }

    fn judge(&self, s: &Settings, id: &str, name: &str) -> Result<()> {
        let m = self.open(name)?.0;
        let who = m.person();
        let subject = m.headers.subject();
        let gone = || fs::remove_file(self.dir.join("queue").join(name));
        // Documented: this list is stronger than the others.
        if self.fits(List::Ignore, &m)? {
            self.log(&format!("deleted, on the ignore list: {who}: {subject}"));
            return Ok(gone()?);
        }
        // Not the question of another server like this one, and no notice that somebody is on holiday.
        let asked = ID.captures(&subject.to_ascii_lowercase()).map(|c| c[1].to_owned());
        if let Some(asked) = asked.filter(|_| !m.headers.automatic()) {
            // First, or it would be delivered with the other messages of the same sender.
            gone()?;
            return self.confirmed(s, &asked, &m);
        }
        if self.fits(List::Allow, &m)? {
            if s.allow_associates {
                self.add(List::Allow, &m.headers.people(&["to", "from", "cc"]))?;
            }
            self.forward(name, &m)?;
            self.deliver(name, &m)?;
            self.log(&format!("delivered, on the allow list: {who}: {subject}"));
            return Ok(());
        }
        if self.fits(List::Block, &m)? {
            if self.may_answer(&m)? {
                self.answer(Template::Blacklist, s, &m, id);
            }
            self.log(&format!("deleted, on the block list: {who}: {subject}"));
            return Ok(gone()?);
        }
        if m.headers.spam_score().is_some_and(|score| score < s.spam_score) {
            self.deliver(name, &m)?;
            self.log(&format!("delivered, its spam score is low: {who}: {subject}"));
            return Ok(());
        }
        let asked = self.may_answer(&m)?;
        if asked {
            self.answer(Template::Verify, s, &m, id);
        }
        let how = if asked { "asked the sender" } else { "without a question to the sender" };
        self.log(&format!("waits, {how}: {who}: {subject}"));
        Ok(())
    }

    /// Whoever knows the number got our question, so the address is theirs.
    fn confirmed(&self, s: &Settings, id: &str, answer: &Known) -> Result<()> {
        let name = format!("{id}.msg");
        let Ok((first, _)) = self.open(&name) else {
            self.log(&format!("an answer to no message that waits: {}", answer.person()));
            if self.may_answer(answer)? {
                self.answer(Template::ReturnVerify, s, answer, id);
            }
            return Ok(());
        };
        self.add(List::Allow, std::slice::from_ref(&first.sender))?;
        let mut names = self.same_sender(&first)?;
        // The one that was asked about comes last: if Exim fails, the same answer works again.
        names.sort_by_key(|n| *n == name);
        for name in names {
            let m = self.open(&name)?.0;
            self.forward(&name, &m)?;
            self.deliver(&name, &m)?;
        }
        self.log(&format!("confirmed: {}", first.sender));
        if is_address(&first.sender) {
            self.answer(Template::VerifyReleased, s, &first, id);
        }
        Ok(())
    }

    /// Mail from this mailbox to somebody, who may then answer.
    pub fn learn(&self, recipient: &str) -> Result<()> {
        let _lock = self.enter()?;
        if self.settings()?.allow_recipients {
            self.add(List::Allow, &[recipient.to_ascii_lowercase()])?;
        }
        Ok(())
    }

    // ---- the queue ----

    fn waiting(&self) -> Result<Vec<String>> {
        let names = fs::read_dir(self.dir.join("queue"))?.flatten().filter_map(|e| e.file_name().into_string().ok());
        Ok(names.filter(|n| is_name(n)).collect())
    }

    /// The message, and the place after our own first line.
    fn open(&self, name: &str) -> Result<(Known, File)> {
        ensure!(is_name(name), "not a message");
        let mut file = File::open(self.dir.join("queue").join(name))?;
        let mut text = vec![];
        (&mut file).take(MOST_HEADERS).read_to_end(&mut text)?;
        let first = text.iter().position(|b| *b == b'\n').map_or(0, |n| n + 1);
        let line = String::from_utf8_lossy(&text[..first]);
        let sender = line.split(' ').nth(1).filter(|s| is_address(s)).unwrap_or_default().to_owned();
        let headers = Headers::read(&text[first..]);
        file.seek(SeekFrom::Start(first as u64))?;
        Ok((Known { sender, headers }, file))
    }

    fn same_sender(&self, m: &Known) -> Result<Vec<String>> {
        let who = m.person();
        let same = |n: &String| self.open(n).is_ok_and(|(other, _)| other.person() == who);
        Ok(self.waiting()?.into_iter().filter(same).collect())
    }

    fn process(&self, action: Action, name: &str, m: &Known) -> (Vec<String>, Option<String>) {
        let mut files = vec![];
        let mut work = || -> Result<()> {
            match action {
                Action::Whitelist => self.add(List::Allow, &[m.person()])?,
                Action::Blacklist => self.add(List::Block, &[m.person()])?,
                Action::Ignore => self.add(List::Ignore, &[m.person()])?,
                _ => {}
            }
            let names = match action {
                Action::Deliver | Action::Delete => vec![name.to_owned()],
                _ => self.same_sender(m)?,
            };
            for name in names {
                match action {
                    Action::Deliver | Action::DeliverAll | Action::Whitelist => {
                        self.deliver(&name, &self.open(&name).context("The message is no longer waiting.")?.0)?;
                    }
                    _ => fs::remove_file(self.dir.join("queue").join(&name))
                        .context("The message is no longer waiting.")?,
                }
                files.push(name);
            }
            Ok(())
        };
        let problem = work().err().map(|e| e.to_string());
        (files, problem)
    }

    // ---- questions of the broker ----

    pub fn run(&self, work: Work) -> std::result::Result<Reply, String> {
        let trouble = |e: anyhow::Error| format!("The settings of this mailbox could not be used: {e}");
        let _lock = self.enter().map_err(trouble)?;
        if let Some(why) = refused(&work) {
            return Err(why);
        }
        self.work(work).map_err(trouble)?.ok_or_else(|| "This message is not waiting here.".into())
    }

    fn work(&self, work: Work) -> Result<Option<Reply>> {
        let path = |t| format!("forms/{}", templates::file(t));
        Ok(Some(match work {
            Work::Settings => Reply::Settings(self.settings()?),
            Work::Save(s) => {
                self.save("settings.json", &serde_json::to_string_pretty(&s)?)?;
                self.tidy(&s)?;
                Reply::Done
            }
            Work::List(list) => Reply::Lines(self.lines(Self::file(list))?),
            Work::SetList(list, rules) => {
                self.save(Self::file(list), &rules.iter().map(|r| format!("{}\n", r.trim())).collect::<String>())?;
                Reply::Done
            }
            Work::Forwarders => Reply::Lines(self.lines("forward-list.txt")?),
            Work::SetForwarders(all) => {
                self.save("forward-list.txt", &all.iter().map(|a| format!("{a}\n")).collect::<String>())?;
                Reply::Done
            }
            Work::Template(t) => Reply::Text(self.read(&path(t))?.unwrap_or_else(|| templates::default(t).into())),
            Work::SetTemplate(t, Some(text)) => {
                self.save(&path(t), &text)?;
                Reply::Done
            }
            Work::SetTemplate(t, None) => match fs::remove_file(self.dir.join(path(t))) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
                _ => Reply::Done,
            },
            Work::Log(date) => {
                let date = date.unwrap_or_else(now);
                let name = format!("log/{}.log", day(date));
                let lines = self.lines(&name)?;
                let path = self.dir.join(&name);
                let path = if path.exists() { path.to_string_lossy().into_owned() } else { String::new() };
                // The newest are the ones that somebody looks for.
                let lines = lines[lines.len().saturating_sub(5000)..].to_vec();
                Reply::Log { date, path, lines }
            }
            Work::Queue(date) => {
                self.tidy(&self.settings()?)?;
                let mut all = vec![];
                for file in self.waiting()? {
                    let Ok((m, open)) = self.open(&file) else { continue };
                    let time = open.metadata()?.modified()?.duration_since(SystemTime::UNIX_EPOCH)?.as_secs() as i64;
                    if date.is_none_or(|d| day(d) == day(time)) {
                        all.push(Waiting { from: m.person(), file, subject: m.headers.subject(), time });
                    }
                }
                all.sort_by_key(|w| std::cmp::Reverse(w.time));
                Reply::Queue(all)
            }
            Work::Message(name) => {
                if !self.waiting()?.contains(&name) {
                    return Ok(None);
                }
                let mut text = vec![];
                File::open(self.dir.join("queue").join(name))?.take(1 << 20).read_to_end(&mut text)?;
                // Documented: the first 200 lines.
                Reply::Text(String::from_utf8_lossy(&text).lines().take(200).map(|l| format!("{l}\n")).collect())
            }
            Work::Process { actions, files } => {
                let mut done = vec![];
                for name in files {
                    let known = self.open(&name).map(|(m, _)| m);
                    for action in &actions {
                        let (email, (files, problem)) = match &known {
                            Ok(m) => (m.person(), self.process(*action, &name, m)),
                            Err(_) => (String::new(), (vec![], Some("This message is not waiting here.".into()))),
                        };
                        done.push(Processed { email, action: *action, files, problem });
                    }
                }
                Reply::Processed(done)
            }
        }))
    }
}

/// Exim removes the header before the mail is delivered.
const FOLDER: &str = "X-PanelKeel-Folder";

fn is_folder(text: &str) -> bool {
    let simple = |b: u8| b.is_ascii_alphanumeric() || b"+-_.".contains(&b);
    text.starts_with('+') && text.len() <= 100 && text.bytes().all(simple)
}

fn is_name(name: &str) -> bool {
    name.strip_suffix(".msg")
        .is_some_and(|id| id.len() == 24 && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

/// What cannot be done, and why.
fn refused(work: &Work) -> Option<String> {
    match work {
        Work::Save(s) => {
            if s.from_name.len() > 100 || s.from_name.chars().any(char::is_control) {
                return Some("The name can have 100 characters at most.".into());
            }
            if !(1..=365).contains(&s.queue_days) {
                return Some("Messages can be kept for 1 to 365 days.".into());
            }
            (!(-100.0..=100.0).contains(&s.spam_score)).then(|| "The spam score must be between -100 and 100.".into())
        }
        Work::SetList(_, all) if all.len() > rules::MOST_RULES => {
            Some(format!("A list can have {} rules at most.", rules::MOST_RULES))
        }
        Work::SetList(_, all) => all.iter().find_map(|r| rules::Rule::read(r).err()),
        Work::SetForwarders(all) if all.len() > MOST_FORWARDERS => {
            Some(format!("Mail can be forwarded to {MOST_FORWARDERS} addresses at most."))
        }
        Work::SetForwarders(all) => all
            .iter()
            .find(|a| !is_address(a))
            .map(|a| format!("“{}” is not a complete email address.", a.escape_debug())),
        Work::SetTemplate(t, Some(text)) => templates::check(*t, text).err(),
        Work::Process { actions, files } if actions.is_empty() || files.is_empty() => {
            Some("Name at least one message and what to do with it.".into())
        }
        Work::Process { files, .. } if files.len() > MOST_WAITING => Some("These are too many messages.".into()),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
