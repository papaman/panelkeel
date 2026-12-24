//! Settings of the web server for all websites: a list of typed ones, the names
//! of index pages, the rotation of the websites' logs, and texts of the
//! administrator. A change that the web server does not survive is undone.

use crate::sites;
use crate::{FakeSystem, Inner, internal, reject, system, web};
use panelkeel_places::here;
use panelkeel_proto::Secret;
use panelkeel_proto::{Failure, webserver::*};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;

/// This part of the state file. The names of index pages are with the websites, which need them. The
/// texts are only in their files, because they can hold passwords.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    values: BTreeMap<String, String>,
    rotation: Rotation,
}

/// Read almost last, because the last one of several equal settings counts, and the distribution has
/// its own in this folder.
const SETTINGS_FILE: &str = "zy-panelkeel-settings.conf";
const ROTATION_FILE: &str = "/etc/logrotate.d/panelkeel-websites";
const MOST_TEXT: usize = 64 << 10;
/// Connections of one process. The distribution's number, repeated because the others depend on it.
const THREADS: u32 = 25;
/// Processes that are allowed without a word about it.
const PROCESSES: u32 = 16;

fn file_of(place: Place) -> &'static str {
    match place {
        Place::PreMain => "000-panelkeel-text.conf",
        // Just before `panelkeel.conf`, which brings the websites.
        Place::PreVirtualhost => "panelkeel-text.conf",
        Place::PostVirtualhost => "zz-panelkeel-text.conf",
    }
}

/// What this part does to the operating system.
pub trait System {
    /// Writes a file of the web server's settings, `None` removes it. If the web server refuses it, or ends with
    /// it, the old one is back when this returns. `anew` is for what counts only after a new start.
    fn set_web_server_file(&mut self, name: &str, text: Option<&str>, anew: bool) -> io::Result<()>;
    fn web_server_file(&self, name: &str) -> io::Result<Option<String>>;
    fn set_log_rotation(&mut self, text: &str) -> io::Result<()>;
    /// The web server's own test does not look at these, and it would end with a list that has no valid one.
    fn test_ciphers(&self, list: &str) -> io::Result<()>;
    /// Whether the web server serves many visitors with one process, as the distribution sets it up.
    fn has_threads(&self) -> bool;
}

impl System for system::Linux {
    fn set_web_server_file(&mut self, name: &str, text: Option<&str>, anew: bool) -> io::Result<()> {
        sites::apply_server_file(&Path::new(here().apache_conf).join(name), text, anew)
    }
    fn web_server_file(&self, name: &str) -> io::Result<Option<String>> {
        match std::fs::read_to_string(Path::new(here().apache_conf).join(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            text => text.map(Some),
        }
    }
    fn set_log_rotation(&mut self, text: &str) -> io::Result<()> {
        let mut changes = sites::Changes::default();
        let result = changes.set(Path::new(ROTATION_FILE), Some(text)).and_then(|_| {
            // Only a look: nothing is rotated.
            system::run("logrotate", ["--debug", "--state", "/dev/null", ROTATION_FILE], None)
        });
        if result.is_err() {
            changes.undo();
        }
        result
    }
    fn test_ciphers(&self, list: &str) -> io::Result<()> {
        system::run("openssl", ["ciphers", list], None)
    }
    fn has_threads(&self) -> bool {
        sites::has_module("mpm_event") || sites::has_module("mpm_worker")
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    pub files: BTreeMap<String, String>,
    pub rotation: String,
    /// The web server refuses everything.
    pub fail: bool,
    pub new_starts: u32,
}

impl System for FakeSystem {
    fn set_web_server_file(&mut self, name: &str, text: Option<&str>, anew: bool) -> io::Result<()> {
        if self.webserver.fail {
            return Err(io::Error::other("told to fail"));
        }
        self.webserver.new_starts += anew as u32;
        match text {
            Some(text) => self.webserver.files.insert(name.into(), text.into()),
            None => self.webserver.files.remove(name),
        };
        Ok(())
    }
    fn web_server_file(&self, name: &str) -> io::Result<Option<String>> {
        Ok(self.webserver.files.get(name).cloned())
    }
    fn set_log_rotation(&mut self, text: &str) -> io::Result<()> {
        self.webserver.rotation = text.into();
        Ok(())
    }
    fn test_ciphers(&self, list: &str) -> io::Result<()> {
        if list.contains("NO-SUCH") { Err(io::Error::other("no cipher match")) } else { Ok(()) }
    }
    fn has_threads(&self) -> bool {
        true
    }
}

fn checked(name: &str, value: &str) -> Result<(), Failure> {
    let Some(setting) = SETTINGS.iter().find(|s| s.name == name) else {
        return reject(format!("The panel does not change the setting “{}”.", name.escape_debug()));
    };
    match setting.kind {
        Kind::Choice(all) if all.contains(&value) => Ok(()),
        Kind::Choice(all) => reject(format!("“{name}” must be one of: {}.", all.join(", "))),
        Kind::Number(least, most, step) => match value.parse::<u32>() {
            // Without a sign and leading zeros, so that every number has one form.
            Ok(n) if (least..=most).contains(&n) && n % step == 0 && n.to_string() == value => Ok(()),
            _ if step > 1 => reject(format!("“{name}” must be a multiple of {step} from {least} to {most}.")),
            _ => reject(format!("“{name}” must be a whole number from {least} to {most}.")),
        },
        Kind::Ciphers => {
            let plain = |b: u8| b.is_ascii_alphanumeric() || b":+!@=_-".contains(&b);
            if (3..=2000).contains(&value.len()) && value.bytes().all(plain) && !value.starts_with('-') {
                return Ok(());
            }
            reject(format!("“{name}” must be names of ciphers with colons between them."))
        }
    }
}

/// How many processes may run, if that has to be said.
fn processes(values: &BTreeMap<String, String>) -> Option<u32> {
    let visitors: u32 = values.get("MaxRequestWorkers")?.parse().ok()?;
    Some((visitors / THREADS).max(PROCESSES))
}

fn text_of(values: &BTreeMap<String, String>) -> Option<String> {
    if values.is_empty() {
        return None;
    }
    let mut text = String::from("# Written by the panel. Changes here are overwritten.\n");
    let mut secure = String::new();
    for (name, value) in values {
        match name.as_str() {
            "SSLProtocol" => secure += &format!("    SSLProtocol -all +{}\n", value.replace(' ', " +")),
            // The names of the newest protocol's ciphers are another setting for the web server.
            "SSLCipherSuite" => secure += &format!("    SSLCipherSuite {value}\n"),
            "SSLUseStapling" => {
                secure += &format!("    SSLUseStapling {value}\n");
                if value == "On" {
                    // Without an answer from the authority, visitors get none instead of an error.
                    secure += "    SSLStaplingReturnResponderErrors off\n";
                    secure += "    SSLStaplingCache \"shmcb:${APACHE_RUN_DIR}/panelkeel_stapling(512000)\"\n";
                }
            }
            "MaxRequestWorkers" => {
                let processes = processes(values).unwrap_or(PROCESSES);
                text += &format!("ServerLimit {processes}\nThreadsPerChild {THREADS}\n{name} {value}\n");
            }
            _ => text += &format!("{name} {value}\n"),
        }
    }
    if !secure.is_empty() {
        text += &format!("<IfModule ssl_module>\n{secure}</IfModule>\n");
    }
    Some(text)
}

/// The same as `deploy/setup/10-web.sh` writes for a new server, with other numbers.
fn rotation_text(r: Rotation) -> String {
    let every = match r.every {
        Every::Day => "daily",
        Every::Week => "weekly",
        Every::Month => "monthly",
    };
    let size = r.megabytes.map(|m| format!("    maxsize {m}M\n")).unwrap_or_default();
    format!(
        "# Written by the panel. Changes here are overwritten.
{}/domlogs/* {{
    {every}
{size}    rotate {}
    compress
    delaycompress
    missingok
    notifempty
    olddir old
    createolddir 0750 root root
    sharedscripts
    postrotate
        systemctl reload {} >/dev/null 2>&1 || true
    endscript
}}
",
        here().apache_logs,
        r.keep,
        here().apache_service,
    )
}

/// What the web server says helps the administrator. It can quote a line of their text, so it is not logged.
fn refused(e: io::Error) -> Failure {
    panelkeel_log::warn!("the web server refused new settings, and they were undone");
    Failure::Rejected(format!("The web server does not accept this, so nothing was changed. It says: {e}"))
}

fn index_checked(names: Vec<String>) -> Result<Vec<String>, Failure> {
    if names.is_empty() || names.len() > 30 {
        return reject("Give 1 to 30 names of files.");
    }
    let good = |n: &String| {
        // Names that begin with a dot are closed to visitors, and the web server has a meaning of its own for “disabled”.
        (1..=100).contains(&n.len())
            && !n.starts_with(['.', '-'])
            && n != "disabled"
            && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if let Some(bad) = names.iter().find(|n| !good(n)) {
        return reject(format!("“{}” is not a name that an index page can have.", bad.escape_debug()));
    }
    let mut seen = std::collections::BTreeSet::new();
    Ok(names.into_iter().filter(|n| seen.insert(n.clone())).collect())
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::Show => {
            let s = &p.store.state;
            let index = web::index(&s.web);
            return Ok(Reply::State { values: s.webserver.values.clone(), index, rotation: s.webserver.rotation });
        }
        Op::Index => return Ok(Reply::Index(web::index(&p.store.state.web))),
        Op::Texts => {
            let mut all = BTreeMap::new();
            for place in Place::ALL {
                let text =
                    p.system.web_server_file(file_of(place)).map_err(internal("read the web server's settings"))?;
                all.insert(place, Secret(text.unwrap_or_default()));
            }
            return Ok(Reply::Texts(all));
        }
        Op::Set { values } => {
            if values.is_empty() {
                return reject("Name at least one setting.");
            }
            let before = p.store.state.webserver.values.clone();
            let mut now = before.clone();
            for (name, value) in values {
                match value {
                    Some(value) => {
                        checked(&name, &value)?;
                        if ["StartServers", "MaxRequestWorkers"].contains(&name.as_str()) && !p.system.has_threads() {
                            return reject(format!(
                                "“{name}” can be changed only if the web server uses its module “mpm_event” or “mpm_worker”."
                            ));
                        }
                        if name == "SSLCipherSuite" && p.system.test_ciphers(&value).is_err() {
                            return reject("OpenSSL knows none of these ciphers. Nothing was changed.");
                        }
                        now.insert(name, value);
                    }
                    None if SETTINGS.iter().any(|s| s.name == name) => _ = now.remove(&name),
                    None => checked(&name, "")?,
                }
            }
            let limit = |v| processes(v).unwrap_or(PROCESSES);
            let anew = limit(&before) != limit(&now);
            p.system.set_web_server_file(SETTINGS_FILE, text_of(&now).as_deref(), anew).map_err(refused)?;
            if let Err(e) = p.store.update(|s| s.webserver.values = now) {
                let _ = p.system.set_web_server_file(SETTINGS_FILE, text_of(&before).as_deref(), anew);
                return Err(internal("save the settings")(e));
            }
        }
        Op::SetIndex { names } => web::set_index(p, index_checked(names)?)?,
        Op::SetRotation { rotation } => {
            if !(1..=520).contains(&rotation.keep) {
                return reject("Keep 1 to 520 old logs.");
            }
            if rotation.megabytes.is_some_and(|m| !(1..=100_000).contains(&m)) {
                return reject("The largest size must be 1 to 100000 MB.");
            }
            let before = p.store.state.webserver.rotation;
            p.system.set_log_rotation(&rotation_text(rotation)).map_err(internal("change the rotation of logs"))?;
            if let Err(e) = p.store.update(|s| s.webserver.rotation = rotation) {
                let _ = p.system.set_log_rotation(&rotation_text(before));
                return Err(internal("save the rotation of logs")(e));
            }
        }
        Op::SetText { place, text } => {
            let text = text.0.replace("\r\n", "\n");
            if text.len() > MOST_TEXT {
                return reject("The text is too long. At most 64 KB are possible.");
            }
            if text.contains(|c: char| c.is_control() && c != '\n' && c != '\t') {
                return reject("The text holds characters that no settings file can have.");
            }
            // A line that goes on after the end would swallow the first one of another file.
            if text.trim_end_matches(['\n', ' ', '\t']).ends_with('\\') {
                return reject("The last line must not end with “\\”.");
            }
            let text = if text.trim().is_empty() { None } else { Some(text.trim_end().to_owned() + "\n") };
            p.system.set_web_server_file(file_of(place), text.as_deref(), false).map_err(refused)?;
        }
    }
    Ok(Reply::Done)
}

impl<S: system::System> crate::Panel<S> {
    /// An update, a repair or a way back to an earlier version can leave other files than the state says.
    pub fn keep_web_server(&self) {
        let mut p = self.lock();
        let State { values, rotation } = p.store.state.webserver.clone();
        let mut done = p.system.set_web_server_file(SETTINGS_FILE, text_of(&values).as_deref(), false);
        // The installation writes the usual one itself.
        if rotation != Rotation::default() {
            done = done.and(p.system.set_log_rotation(&rotation_text(rotation)));
        }
        if let Err(e) = done {
            panelkeel_log::error!("the settings of the web server are not in use: {e}");
        }
    }
}

#[cfg(test)]
mod tests;
