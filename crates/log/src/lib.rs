//! The panel's own log: one JSON object per line, so that text from outside
//! cannot start a new line or look like another field.
//!
//! Each program writes files of its own, because each runs as another user.
//! Entries of one request share a number, also across programs. Secrets are
//! the callers' duty: `Secret` prints as hidden, and [`tidy`] takes out keys.

mod files;
mod limiter;
pub mod read;

pub use files::day_of;
pub use limiter::Limiter;

use files::Files;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::cell::RefCell;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Detailed notes are written while this file exists.
pub const DEBUG_SWITCH: &str = "/etc/panelkeel/debug-log";
/// Longer texts are cut. No password, name or address is this long, but keys are.
const LONGEST_TEXT: usize = 150;
const LONGEST_VALUE: usize = 4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Debug,
    Info,
    Warn,
    Error,
}

impl Level {
    pub fn name(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }
}

struct Log {
    program: &'static str,
    /// `None` writes to standard error only, for tests and for running by hand.
    files: Option<Mutex<Files>>,
    switch: PathBuf,
    debug: Mutex<(bool, Option<Instant>)>,
}

static LOG: OnceLock<Log> = OnceLock::new();

fn log() -> &'static Log {
    LOG.get_or_init(|| Log::new("panelkeel", None))
}

impl Log {
    fn new(program: &'static str, folder: Option<PathBuf>) -> Self {
        let files = folder.map(|f| Mutex::new(Files::new(f, program)));
        Self { program, files, switch: switch_file(), debug: Mutex::new((false, None)) }
    }

    /// Looked up again every second, so that nobody has to restart a server to find its fault.
    fn debug(&self) -> bool {
        let mut state = self.debug.lock().unwrap_or_else(|e| e.into_inner());
        if state.1.is_none_or(|at| at.elapsed() > Duration::from_secs(1)) {
            *state = (self.switch.exists(), Some(Instant::now()));
        }
        state.0
    }
}

/// Call once, at the start of a service. systemd names the folder in `LOGS_DIRECTORY`.
pub fn init(program: &'static str) {
    let folder = ["PANELKEEL_LOG_DIR", "LOGS_DIRECTORY"].into_iter().find_map(std::env::var_os);
    let _ = LOG.set(Log::new(program, folder.map(PathBuf::from)));
    std::panic::set_hook(Box::new(|info| {
        // A formatted text may hold anything, also a secret. A fixed one cannot.
        let text = info.payload().downcast_ref::<&'static str>().copied();
        let place = info.location().map(ToString::to_string);
        write(Level::Error, "crash", json!({ "text": text.unwrap_or("(text left out)"), "place": place }));
    }));
    write(Level::Info, "start", json!({ "version": env!("CARGO_PKG_VERSION"), "pid": std::process::id() }));
}

/// What a request is known by in every program that works on it.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Context {
    pub request: String,
    /// The command that sent it, such as `whmapi1 createacct`. Empty for the web service.
    #[serde(default)]
    pub via: String,
}

impl Context {
    pub fn new(via: &str) -> Self {
        // Not a secret: it only has to be different from the others.
        let number = std::hash::RandomState::new().build_hasher().finish();
        Self { request: format!("{:012x}", number >> 16), via: via.into() }
    }

    /// Whether it can have come from [`Context::new`].
    pub fn is_sound(&self) -> bool {
        self.request.len() == 12 && self.request.bytes().all(|b| b.is_ascii_hexdigit())
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Context>> = const { RefCell::new(None) };
}

/// Everything this thread logs belongs to the request, until the guard goes.
#[must_use]
pub fn enter(context: Context) -> Guard {
    Guard(CURRENT.replace(Some(context)))
}

pub struct Guard(Option<Context>);

impl Drop for Guard {
    fn drop(&mut self) {
        CURRENT.set(self.0.take());
    }
}

pub fn current() -> Option<Context> {
    CURRENT.with_borrow(Clone::clone)
}

/// `fields` must be an object. Empty and missing values are left out.
pub fn write(level: Level, event: &str, fields: Value) {
    let log = log();
    if level == Level::Debug && !log.debug() {
        return;
    }
    let time = chrono::Utc::now();
    let mut entry = Map::new();
    if let Value::Object(fields) = fields {
        entry.extend(fields.into_iter().filter(|(_, v)| !v.is_null() && v != "" && *v != json!([])));
    }
    // After the fields, which must not replace these.
    entry.insert("time".into(), time.to_rfc3339_opts(chrono::SecondsFormat::Micros, true).into());
    entry.insert("level".into(), level.name().into());
    entry.insert("program".into(), log.program.into());
    entry.insert("event".into(), event.into());
    if let Some(context) = current() {
        entry.insert("request".into(), context.request.into());
        if !context.via.is_empty() {
            entry.insert("via".into(), context.via.into());
        }
    }
    let line = format!("{}\n", Value::Object(entry.clone()));
    let kept = log.files.as_ref().is_some_and(|files| {
        // Nothing may fail because of its log.
        files.lock().unwrap_or_else(|e| e.into_inner()).append(&line, time).is_ok()
    });
    // Problems also go to the system's journal, where `systemctl status` shows them.
    if !kept || level >= Level::Warn {
        eprintln!("panelkeel-{}: {}", log.program, readable(&entry));
    }
}

/// `error!("could not …: {e}")`, and the same for `warn!`, `info!` and `debug!`.
#[macro_export]
macro_rules! error {
    ($($text:tt)*) => { $crate::message($crate::Level::Error, &format!($($text)*)) };
}
#[macro_export]
macro_rules! warn {
    ($($text:tt)*) => { $crate::message($crate::Level::Warn, &format!($($text)*)) };
}
#[macro_export]
macro_rules! info {
    ($($text:tt)*) => { $crate::message($crate::Level::Info, &format!($($text)*)) };
}
#[macro_export]
macro_rules! debug {
    ($($text:tt)*) => { $crate::message($crate::Level::Debug, &format!($($text)*)) };
}

pub fn message(level: Level, text: &str) {
    write(level, "message", json!({ "text": tidy(text) }));
}

/// One entry for people. Everything from outside is quoted, and characters
/// that could control a terminal are escaped.
pub fn readable(entry: &Map<String, Value>) -> String {
    let text = |k: &str| entry.get(k).and_then(Value::as_str).unwrap_or("-");
    let mut out = format!("{:5} {} {}", text("level"), text("request"), text("event")).escape_debug().to_string();
    for (key, value) in entry {
        if ["time", "level", "program", "event", "request"].contains(&key.as_str()) {
            continue;
        }
        let shown = match value {
            Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && b != b'"') => s.clone(),
            Value::String(s) => format!("{s:?}"),
            other => other.to_string().chars().flat_map(shown_char).collect(),
        };
        out.extend([" ", &key.escape_debug().to_string(), "=", &shown]);
    }
    out
}

/// Escapes only what does not print, because JSON has its own quotes.
fn shown_char(c: char) -> Vec<char> {
    if c == '"' || c == '\\' || c == '\'' { vec![c] } else { c.escape_debug().collect() }
}

/// Makes a text fit for the log. In quotes (`"…"` or `“…”`), long values are
/// replaced by their length, because a customer can paste a private key into
/// any field. Blocks of the form `-----BEGIN` go in any case.
pub fn tidy(text: &str) -> String {
    let mut out = String::with_capacity(text.len().min(LONGEST_VALUE));
    let mut rest = text;
    while let Some(start) = rest.find(['"', '“']) {
        let open = if rest[start..].starts_with('"') { '"' } else { '“' };
        let (before, from) = rest.split_at(start + open.len_utf8());
        out.push_str(before);
        let end = closing(from, open).unwrap_or(from.len());
        let (value, after) = from.split_at(end);
        let length = value.chars().count();
        if length > LONGEST_TEXT || value.contains("-----BEGIN") {
            out.push_str(&format!("[{length} characters]"));
        } else {
            out.push_str(value);
        }
        // The closing quote is not an opening one.
        let mut after = after.chars();
        out.extend(after.next());
        rest = after.as_str();
    }
    out.push_str(rest);
    if let Some(start) = out.find("-----BEGIN") {
        out.truncate(start);
        out.push_str("[left out]");
    }
    if out.len() > LONGEST_VALUE {
        let end = (0..=LONGEST_VALUE).rev().find(|at| out.is_char_boundary(*at));
        out.truncate(end.unwrap_or(0));
        out.push('…');
    }
    out
}

fn closing(text: &str, open: char) -> Option<usize> {
    if open == '“' {
        return text.find('”');
    }
    let mut escaped = false;
    text.char_indices().find_map(|(at, c)| {
        let end = c == '"' && !escaped;
        escaped = c == '\\' && !escaped;
        end.then_some(at)
    })
}

/// The file that switches the detailed notes on.
pub fn switch_file() -> PathBuf {
    std::env::var_os("PANELKEEL_DEBUG_SWITCH").map_or(DEBUG_SWITCH.into(), PathBuf::from)
}

/// Switches the detailed notes of every program on or off.
pub fn set_debug(on: bool) -> std::io::Result<()> {
    if on {
        return std::fs::write(switch_file(), "");
    }
    match std::fs::remove_file(switch_file()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The folders of all services, for the program that shows the log.
pub fn folders() -> Vec<PathBuf> {
    match std::env::var_os("PANELKEEL_LOG_DIRS") {
        Some(all) => std::env::split_paths(&all).collect(),
        None => [
            "panelkeel",
            "panelkeel-web",
            "panelkeel-autossl",
            "panelkeel-runner",
            "panelkeel-apps",
            "panelkeel-transport",
        ]
        .map(|n| Path::new("/var/log").join(n))
        .into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_and_long_texts_are_taken_out() {
        let key = "k".repeat(200);
        assert_eq!(tidy(r#"Op { a: "x\"y", b: "z" }"#), r#"Op { a: "x\"y", b: "z" }"#);
        assert_eq!(tidy(&format!("a: \"{key}\", b: \"z\"")), "a: \"[200 characters]\", b: \"z\"");
        assert_eq!(tidy(&format!("no “{key}”.")), "no “[200 characters]”.");
        // An unfinished quote must not save the rest.
        assert_eq!(tidy(&format!("x \"{key}")), "x \"[200 characters]");
        assert!(!tidy("a: \"-----BEGIN PRIVATE KEY-----\\nabc\"").contains("abc"));
        assert!(!tidy("bad -----BEGIN PRIVATE KEY-----\nabc").contains("abc"));
        assert!(tidy(&"é".repeat(5000)).len() < LONGEST_VALUE + 4);
    }

    #[test]
    fn a_readable_entry_is_one_line_without_control_characters() {
        let entry = json!({
            "level": "info", "event": "x", "text": "a\nb\u{1b}[2J\u{9b}\u{202e}", "list": ["\u{202e}", "\n"], "ok": "é",
        });
        let line = readable(entry.as_object().unwrap());
        assert!(!line.chars().any(|c| c.is_control() || c == '\u{202e}'), "{line:?}");
        assert!(line.contains("info  - x"), "{line}");
    }

    #[test]
    fn the_context_ends_with_its_guard() {
        let (a, b) = (Context::new(""), Context::new("x"));
        assert!(a.is_sound() && b.is_sound() && a.request != b.request);
        let outer = enter(a.clone());
        drop(enter(b));
        assert_eq!(current().unwrap().request, a.request);
        drop(outer);
        assert!(current().is_none());
    }
}
