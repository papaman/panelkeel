//! The administrator's scripts: one program with many names. Each script reads its documented
//! arguments and calls API functions, so that everything is checked in the same place.

mod accounts;
mod backups;
mod mail;
mod php;
mod protection;
mod server;
mod services;
mod transfers;

use panelkeel_api::Params;
use panelkeel_proto::{Auth, Broker};
use rustix::termios::{LocalModes, OptionalActions, tcgetattr, tcsetattr};
use serde_json::Value;

/// What went wrong, for the person at the terminal.
pub type Done = Result<(), String>;

struct Script {
    name: &'static str,
    /// The folder below the root of the documented paths.
    folder: &'static str,
    /// The arguments, and what the reader should know about them.
    usage: &'static str,
    run: fn(&Panel, Arguments) -> Done,
    /// Options that take a value.
    values: &'static [&'static str],
    /// Options that do not.
    switches: &'static [&'static str],
}

const SCRIPTS: &[&[Script]] = &[
    accounts::SCRIPTS,
    backups::SCRIPTS,
    mail::SCRIPTS,
    php::SCRIPTS,
    protection::SCRIPTS,
    server::SCRIPTS,
    services::SCRIPTS,
    transfers::SCRIPTS,
];

fn all() -> impl Iterator<Item = &'static Script> {
    SCRIPTS.iter().copied().flatten()
}

/// The documented place of every script, below the root of these paths.
pub fn paths() -> Vec<String> {
    all().map(|s| format!("{}/{}", s.folder, s.name)).collect()
}

/// Runs the script `name`. The arguments do not include the name.
pub fn run(name: &str, args: Vec<String>, broker: &dyn Broker) -> Done {
    let script = all().find(|s| s.name == name).ok_or_else(|| format!("There is no script “{name}” here."))?;
    let usage = format!("Usage: {name} {}", script.usage);
    let mut args = Arguments::read(args, script.values, script.switches).map_err(|e| format!("{e}\n{usage}"))?;
    args.script = script.name;
    if args.has("help") {
        println!("{usage}");
        return Ok(());
    }
    (script.run)(&Panel(broker), args)
}

#[derive(Debug, Default)]
struct Arguments {
    /// The name of the script, for one that has several.
    script: &'static str,
    /// Those without a dash in front, in their order.
    plain: Vec<String>,
    values: Vec<(&'static str, String)>,
    switches: Vec<&'static str>,
}

impl Arguments {
    /// Undocumented: `--name=value` and `--name value` mean the same, and an unknown option is an error.
    fn read(args: Vec<String>, values: &'static [&str], switches: &'static [&str]) -> Result<Self, String> {
        let mut out = Self::default();
        let mut args = args.into_iter();
        while let Some(arg) = args.next() {
            // One dash alone stands for standard input.
            if !arg.starts_with('-') || arg == "-" {
                out.plain.push(arg);
                continue;
            }
            let option = arg.trim_start_matches('-');
            let (name, value) = option.split_once('=').map_or((option, None), |(n, v)| (n, Some(v.to_owned())));
            if let Some(name) = values.iter().find(|n| **n == name) {
                let value = value.or_else(|| args.next()).filter(|v| !v.is_empty());
                out.values.push((name, value.ok_or_else(|| format!("“--{name}” needs a value."))?));
            } else if value.is_none() && name == "help" {
                out.switches.push("help");
            } else if let Some(name) = switches.iter().find(|n| **n == name && value.is_none()) {
                out.switches.push(name);
            } else {
                return Err(format!("Unknown option “{arg}”."));
            }
        }
        Ok(out)
    }

    fn has(&self, switch: &str) -> bool {
        self.switches.contains(&switch)
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.values.iter().filter(move |(n, _)| *n == name).map(|(_, v)| v.as_str())
    }

    fn value<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        self.all(name).last()
    }

    fn list(&self, name: &str) -> Vec<String> {
        self.all(name).flat_map(|v| v.split(',')).filter(|v| !v.is_empty()).map(Into::into).collect()
    }

    /// An empty argument counts as left out, because the later ones depend on their place.
    fn at(&self, place: usize) -> Option<&str> {
        self.plain.get(place).map(String::as_str).filter(|v| !v.is_empty())
    }

    fn account(&self) -> Result<&str, String> {
        self.at(0).ok_or_else(|| "Name an account, or use --help.".into())
    }

    /// Nothing may be dropped without a word.
    fn at_most(&self, count: usize) -> Done {
        match self.plain.get(count) {
            Some(extra) => Err(format!("There is one argument too many: “{extra}”.")),
            None => Ok(()),
        }
    }
}

/// The API, with root's rights if the kernel says that this is root.
struct Panel<'a>(&'a dyn Broker);

impl Panel<'_> {
    fn server(&self, function: &str, params: &[(&str, &str)]) -> Result<Value, String> {
        let params = Params::new(params.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        match panelkeel_admin::dispatch(function, &params, &|| Auth::LocalRoot, self.0) {
            panelkeel_admin::Response::AccessDenied => Err("Only root can run this.".into()),
            panelkeel_admin::Response::Answer(a) if a["metadata"]["result"] == 1 => Ok(a),
            panelkeel_admin::Response::Answer(a) => Err(text(&a["metadata"]["reason"])),
        }
    }

    fn customer(&self, user: &str, module: &str, function: &str, params: &[(&str, &str)]) -> Result<Value, String> {
        let params = Params::new(params.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        match panelkeel_uapi::dispatch(module, function, user, &params, &|| Auth::LocalRoot, self.0) {
            panelkeel_uapi::Response::AccessDenied => Err("Only root can run this.".into()),
            panelkeel_uapi::Response::Answer(a) if a["status"] == 1 => Ok(a),
            panelkeel_uapi::Response::Answer(a) => {
                Err(rows(&a["errors"]).iter().map(text).collect::<Vec<_>>().join(" "))
            }
        }
    }

    fn accounts(&self) -> Result<Vec<Value>, String> {
        Ok(rows(&self.server("listaccts", &[])?["data"]["acct"]).to_vec())
    }

    /// The account's domains. Names with a star are left out: they have no records of their own.
    fn domains(&self, user: &str) -> Result<Vec<String>, String> {
        let known = self.server("get_domain_info", &[])?;
        let mine = rows(&known["data"]["domains"]).iter().filter(|d| d["user"] == user);
        let names: Vec<String> = mine.map(|d| text(&d["domain"])).filter(|d| !d.starts_with('*')).collect();
        if names.is_empty() { Err(format!("There is no account “{user}”.")) } else { Ok(names) }
    }
}

fn rows(list: &Value) -> &[Value] {
    list.as_array().map(Vec::as_slice).unwrap_or_default()
}

fn text(v: &Value) -> String {
    v.as_str().map_or_else(|| if v.is_null() { String::new() } else { v.to_string() }, Into::into)
}

/// Reads a password from standard input. At a terminal it asks, and does not show what is typed.
fn secret_line(question: &str) -> Result<String, String> {
    let input = std::io::stdin();
    let before = tcgetattr(&input).ok();
    if let Some(before) = &before {
        let mut quiet = before.clone();
        quiet.local_modes.remove(LocalModes::ECHO);
        tcsetattr(&input, OptionalActions::Flush, &quiet).map_err(|e| e.to_string())?;
        eprint!("{question}");
    }
    let mut line = String::new();
    let read = input.read_line(&mut line);
    if let Some(before) = &before {
        // Nothing can be done if this fails, and the password is still right.
        let _ = tcsetattr(&input, OptionalActions::Flush, before);
        eprintln!();
    }
    read.map_err(|e| format!("Reading the password: {e}"))?;
    let password = line.trim_end_matches(['\r', '\n']);
    if password.is_empty() { Err("The password is empty.".into()) } else { Ok(password.into()) }
}

/// Goes on after a failure, so that one account does not stop the others, and fails at the end.
fn each(names: &[String], mut change: impl FnMut(&str) -> Done) -> Done {
    let mut failed = 0;
    for name in names {
        if let Err(why) = change(name) {
            eprintln!("{name}: {why}");
            failed += 1;
        }
    }
    if failed == 0 { Ok(()) } else { Err(format!("{failed} of {} failed.", names.len())) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(args: &[&str]) -> Result<Arguments, String> {
        Arguments::read(args.iter().map(|a| a.to_string()).collect(), &["user", "quota"], &["force"])
    }

    #[test]
    fn arguments() {
        let a = read(&["bob", "--user=a,b", "", "--user", "c", "--force", "-"]).unwrap();
        assert_eq!((a.plain.as_slice(), a.has("force")), (&["bob".to_owned(), String::new(), "-".into()][..], true));
        assert_eq!((a.list("user"), a.value("user")), (vec!["a".into(), "b".into(), "c".into()], Some("c")));
        assert_eq!((a.at(0), a.at(1), a.at(9)), (Some("bob"), None, None));
        assert!(a.at_most(3).is_ok() && a.at_most(2).is_err());
        for wrong in [&["--user"][..], &["--user="], &["--what"], &["--force=1"], &["--help=1"]] {
            assert!(read(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn names_are_used_once() {
        let mut names: Vec<_> = all().map(|s| s.name).collect();
        names.sort_unstable();
        let count = names.len();
        names.dedup();
        assert_eq!(names.len(), count);
    }
}
