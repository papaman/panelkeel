//! Settings of the whole server: one table of known names, and their values.
//!
//! A part adds a setting in three steps:
//! 1. a constant of type [`Key`], and its line in the part's list, which [`tables`] names;
//! 2. it reads the value with `state.settings.flag(&KEY)` or one of the others. The type is
//!    checked when the value is set, so reading cannot fail;
//! 3. if a file or a service depends on the value, a line in [`changed`].
//!
//! Only settings that something reads belong here. The other documented names are in
//! [`others`]: a caller must not believe that they had an effect.

#[cfg(test)]
mod effects;
mod others;

use crate::{Caller, Inner, internal, reject, system};
use panelkeel_proto::Failure;
use panelkeel_proto::settings::{Kind, Module, Op, Reply, Saved, Setting};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io;

/// Of a saved configuration, in bytes.
const LARGEST: u64 = 128 << 10;

/// A setting that this server knows. The defaults are the documented ones.
pub struct Key {
    pub module: Module,
    pub name: &'static str,
    pub kind: KeyKind,
    pub default: &'static str,
    /// The part that reads it, for people.
    pub part: &'static str,
}

pub enum KeyKind {
    Flag,
    /// The smallest and the largest value.
    Number(u64, u64),
    /// A number between these, or this word for “not set”. 0 and nothing at all are that word too.
    NumberOr(u64, u64, &'static str),
    Decimal(f64, f64),
    Choice(&'static [&'static str]),
    /// Checks a text, and returns it as it is stored. The error is for people.
    Text(fn(&str) -> Result<String, String>),
}

impl Key {
    pub const fn main(name: &'static str, kind: KeyKind, default: &'static str, part: &'static str) -> Self {
        Self { module: Module::Main, name, kind, default, part }
    }

    pub(crate) fn check(&self, value: &str) -> Result<String, String> {
        let name = self.name;
        match &self.kind {
            KeyKind::Flag if ["0", "1"].contains(&value) => Ok(value.into()),
            KeyKind::Flag => Err(format!("“{name}” must be 1 or 0.")),
            KeyKind::Number(least, most) => match value.parse::<u64>() {
                Ok(n) if (*least..=*most).contains(&n) => Ok(n.to_string()),
                _ => Err(format!("“{name}” must be a whole number from {least} to {most}.")),
            },
            KeyKind::NumberOr(least, most, word) => match value {
                "" | "undef" | "unlimited" | "disabled" => Ok((*word).into()),
                "0" if *least > 0 => Ok((*word).into()),
                _ => match value.parse::<u64>() {
                    Ok(n) if (*least..=*most).contains(&n) => Ok(n.to_string()),
                    _ => Err(format!("“{name}” must be a whole number from {least} to {most}, or “{word}”.")),
                },
            },
            KeyKind::Decimal(least, most) => {
                let plain = value.bytes().all(|b| b.is_ascii_digit() || b == b'.');
                let digits = value.split_once('.').map_or(0, |(_, d)| d.len());
                match value.parse::<f64>() {
                    Ok(n) if plain && digits <= 2 && (*least..=*most).contains(&n) => Ok(value.into()),
                    _ => Err(format!(
                        "“{name}” must be a number from {least} to {most}, with up to two digits after the point."
                    )),
                }
            }
            KeyKind::Choice(all) if all.contains(&value) => Ok(value.into()),
            KeyKind::Choice(all) => Err(format!("“{name}” must be one of: {}.", all.join(", "))),
            KeyKind::Text(check) => check(value),
        }
    }

    pub(crate) fn describe(&self, values: &Values) -> Setting {
        Setting {
            module: self.module,
            key: self.name.into(),
            part: self.part.into(),
            kind: match &self.kind {
                KeyKind::Flag => Kind::Flag,
                KeyKind::Number(least, most) => Kind::Number { least: *least, most: *most },
                KeyKind::Decimal(least, most) => Kind::Decimal { least: *least, most: *most },
                KeyKind::Choice(all) => Kind::Choice(all.iter().map(|c| c.to_string()).collect()),
                KeyKind::NumberOr(..) | KeyKind::Text(_) => Kind::Text,
            },
            default: self.default.into(),
            value: values.text(self).into(),
        }
    }
}

/// The settings of every part. Each part adds its own line.
fn tables() -> impl Iterator<Item = &'static Key> {
    let parts = [
        crate::domains::SETTINGS,
        crate::features::SETTINGS,
        crate::ipv6::SETTINGS,
        crate::lists::SETTINGS,
        crate::mail::SETTINGS,
        crate::mailserver::SETTINGS,
        crate::delivery::SETTINGS,
        crate::server::SETTINGS,
        crate::ssl::SETTINGS,
        crate::people::SETTINGS,
        crate::calendars::SETTINGS,
        crate::webdisk::SETTINGS,
        crate::resellers::SETTINGS,
        crate::personal::SETTINGS,
        crate::stats::SETTINGS,
        crate::session::SETTINGS,
        crate::backup::SETTINGS,
        crate::db::SETTINGS,
        crate::files::SETTINGS,
        crate::security::SETTINGS,
    ];
    parts.into_iter().flatten()
}

fn find(module: Module, name: &str) -> Result<&'static Key, Failure> {
    tables().find(|k| k.module == module && k.name == name).ok_or_else(|| {
        if let Some(why) = others::refused(module, name) {
            return Failure::Rejected(format!("“{name}” cannot be set on this server. {why}"));
        }
        let name = name.escape_debug();
        Failure::Rejected(format!("This server has no setting “{name}” in “{}”, so it has no effect.", module.name()))
    })
}

/// The values that differ from the defaults. Part of the state file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Values(BTreeMap<String, String>);

impl Values {
    fn place(key: &Key) -> String {
        format!("{}/{}", key.module.name(), key.name)
    }

    pub fn text<'a>(&'a self, key: &Key) -> &'a str
    where
        'static: 'a,
    {
        self.0.get(&Self::place(key)).map_or(key.default, String::as_str)
    }

    pub fn flag(&self, key: &Key) -> bool {
        self.text(key) == "1"
    }

    pub fn number(&self, key: &Key) -> u64 {
        self.read(key)
    }

    /// Nothing if the setting has its word for “not set”.
    pub fn maybe(&self, key: &Key) -> Option<u64> {
        self.text(key).parse().ok()
    }

    pub fn decimal(&self, key: &Key) -> f64 {
        self.read(key)
    }

    /// The default stands in for a value that another version of the panel wrote.
    fn read<T: std::str::FromStr + Default>(&self, key: &Key) -> T {
        self.text(key).parse().or_else(|_| key.default.parse()).unwrap_or_default()
    }

    pub(crate) fn set(&mut self, key: &Key, value: String) {
        if value == key.default {
            self.0.remove(&Self::place(key));
        } else {
            self.0.insert(Self::place(key), value);
        }
    }
}

/// Runs before a value is saved, for checks that need more than the value.
fn check<S: system::System>(p: &Inner<S>, key: &Key, value: &str) -> Result<(), Failure> {
    if crate::ipv6::SETTINGS.iter().any(|k| k.name == key.name) {
        return crate::ipv6::check_setting(p, key, value);
    }
    Ok(())
}

/// Runs after a value was saved. After an error the old value comes back, and this runs again with it.
/// Parts whose files or services depend on a setting add a line: `name if name == KEY.name => …`.
fn changed<S: system::System>(p: &mut Inner<S>, key: &Key) -> io::Result<()> {
    match key.name {
        name if name == crate::lists::COUNT.name => crate::mail::refresh(p),
        name if crate::ipv6::SETTINGS.iter().any(|k| k.name == name) => crate::ipv6::setting_changed(p, key),
        name if crate::mail::in_files(name) => crate::mail::refresh(p),
        name if name == crate::mailserver::RETRY_MINUTES.name => crate::mailserver::refresh(p),
        name if name == crate::mailserver::ONLY_SERVER_SENDS.name => crate::mailserver::firewall(p),
        _ => Ok(()),
    }
}

/// Those that make sense on every server. The others name addresses of this one.
pub(crate) fn for_others(values: &Values) -> panelkeel_proto::nodes::Sent {
    let shared = tables().filter(|k| !crate::ipv6::SETTINGS.iter().any(|own| own.name == k.name));
    shared.map(|k| (k.module, k.name.to_owned(), values.text(k).to_owned())).collect()
}

/// Takes several settings over, or none of them. Names that nothing here reads are reported.
fn take<S: system::System>(p: &mut Inner<S>, given: panelkeel_proto::nodes::Sent) -> Result<Reply, Failure> {
    let (mut changes, mut unknown) = (BTreeMap::new(), vec![]);
    for (module, name, value) in given {
        if others::fixed(module, &name).is_some_and(|f| f.value == value) {
            continue;
        }
        let Some(key) = tables().find(|k| k.module == module && k.name == name) else {
            unknown.push(name);
            continue;
        };
        let value = key.check(&value).map_err(Failure::Rejected)?;
        if value != p.store.state.settings.text(key) {
            changes.insert(Values::place(key), (key, value));
        }
    }
    let mut done: Vec<(&Key, String)> = vec![];
    for (key, value) in changes.into_values() {
        let before = p.store.state.settings.text(key).to_owned();
        if let Err(e) = set(p, key, value) {
            for (key, before) in done.into_iter().rev() {
                if let Err(undo) = set(p, key, before) {
                    panelkeel_log::error!("could not undo the change of {}: {undo:?}", key.name);
                }
            }
            return Err(e);
        }
        done.push((key, before));
    }
    Ok(Reply::Restored { changed: done.into_iter().map(|(k, _)| k.name.to_owned()).collect(), unknown })
}

/// JSON, or lines of the form `name=value`, as documented.
fn read_saved(module: Module, text: &str) -> Result<panelkeel_proto::nodes::Sent, Failure> {
    let bad =
        || Failure::Rejected("This is not a saved configuration: neither JSON nor lines with “name=value”.".into());
    if text.trim_start().starts_with('{') {
        let all: BTreeMap<String, serde_json::Value> = serde_json::from_str(text).map_err(|_| bad())?;
        let plain = |(name, value): (String, serde_json::Value)| {
            let value = match value {
                serde_json::Value::String(s) => s,
                serde_json::Value::Number(n) => n.to_string(),
                serde_json::Value::Bool(b) => u8::from(b).to_string(),
                serde_json::Value::Null => String::new(),
                _ => return Err(Failure::Rejected(format!("“{}” has no plain value.", name.escape_debug()))),
            };
            Ok((module, name, value))
        };
        return all.into_iter().map(plain).collect();
    }
    let lines = text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'));
    let one = |l: &str| {
        let (name, value) = l.split_once('=').ok_or_else(bad)?;
        Ok((module, name.trim().to_owned(), value.trim().to_owned()))
    };
    lines.map(one).collect()
}

/// A file of root. Anything else could be a trick of an account to have root read it.
fn read_file(path: &str) -> Result<String, Failure> {
    if !path.starts_with('/') || path.split('/').any(|p| p == "..") {
        return reject("The path must begin with “/” and lead straight to the file.");
    }
    let file = crate::backup::open_safely(std::path::Path::new(path)).map_err(Failure::Rejected)?;
    let mut text = String::new();
    io::Read::read_to_string(&mut io::Read::take(file, LARGEST + 1), &mut text)
        .map_err(|_| Failure::Rejected("The file cannot be read as text.".into()))?;
    if text.len() as u64 > LARGEST { reject("The file is too large.") } else { Ok(text) }
}

fn set<S: system::System>(p: &mut Inner<S>, key: &'static Key, value: String) -> Result<(), Failure> {
    let before = p.store.state.settings.text(key).to_owned();
    if value == before {
        return Ok(());
    }
    check(p, key, &value)?;
    p.save(|s| s.settings.set(key, value))?;
    if let Err(e) = changed(p, key) {
        p.save(|s| s.settings.set(key, before))?;
        if let Err(undo) = changed(p, key) {
            panelkeel_log::error!("could not undo the change of {}: {undo}", key.name);
        }
        return Err(internal("apply the setting")(e));
    }
    Ok(())
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::ForWeb => return Ok(Reply::ForWeb(crate::session::for_web(&p.store.state.settings))),
        Op::ForPackages => {
            caller.need("add-pkg")?;
            return Ok(crate::resellers::for_packages(&p.store.state.settings));
        }
        _ => caller.need("all")?,
    }
    match op {
        Op::ForWeb | Op::ForPackages => Err(Failure::AccessDenied),
        Op::List => Ok(Reply::Settings(tables().map(|k| k.describe(&p.store.state.settings)).collect())),
        Op::Get { module, key } => match others::fixed(module, &key) {
            Some(fixed) => Ok(Reply::Setting(fixed.describe())),
            None => Ok(Reply::Setting(find(module, &key)?.describe(&p.store.state.settings))),
        },
        Op::Set { module, key, value } => {
            if let Some(fixed) = others::fixed(module, &key) {
                return if value == fixed.value { Ok(Reply::Setting(fixed.describe())) } else { fixed.refuse() };
            }
            let key = find(module, &key)?;
            let value = key.check(&value).map_err(Failure::Rejected)?;
            set(p, key, value)?;
            Ok(Reply::Setting(key.describe(&p.store.state.settings)))
        }
        Op::Restore { module, from } => {
            let text = match from {
                Saved::File(path) => read_file(&path)?,
                Saved::Text(text) => text,
            };
            take(p, read_saved(module, &text)?)
        }
        Op::Take(given) => take(p, given),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    const FLAG: Key = Key::main("flag", KeyKind::Flag, "1", "tests");
    const NUMBER: Key = Key::main("number", KeyKind::Number(60, 3600), "300", "tests");
    const DECIMAL: Key = Key::main("decimal", KeyKind::Decimal(0.0, 100.0), "82.55", "tests");
    const OR: Key = Key::main("or", KeyKind::NumberOr(1, 100, "undef"), "undef", "tests");
    const CHOICE: Key = Key::main("choice", KeyKind::Choice(&["a", "b"]), "a", "tests");

    #[test]
    fn values_are_checked_before_they_are_kept() {
        for (key, good, bad) in [
            (&FLAG, &["0", "1"][..], &["", "yes", "01", " 1"][..]),
            (&NUMBER, &["60", "3600"], &["59", "3601", "-60", "60.0", "", "99999999999999999999"]),
            (&DECIMAL, &["0", "82.55", "100"], &["100.01", "1.234", "NaN", "inf", "1e1", "-1", "."]),
            (&CHOICE, &["a", "b"], &["", "c", "A"]),
            (&OR, &["", "0", "1", "100", "undef"], &["101", "-1", "x"]),
        ] {
            assert!(good.iter().all(|v| key.check(v).is_ok()), "{}", key.name);
            bad.iter().for_each(|v| assert!(key.check(v).is_err(), "{} {v}", key.name));
        }
    }

    #[test]
    fn a_missing_or_damaged_value_is_the_default() {
        let mut v = Values::default();
        assert!(v.flag(&FLAG) && v.number(&NUMBER) == 300 && v.decimal(&DECIMAL) == 82.55);
        v.set(&NUMBER, "600".into());
        assert_eq!(v.number(&NUMBER), 600);
        v.set(&NUMBER, "300".into());
        assert!(v.0.is_empty(), "defaults are not stored");
        v.0.insert("Main/number".into(), "many".into());
        assert_eq!(v.number(&NUMBER), 300);
    }

    #[test]
    fn the_table_is_sound() {
        let mut seen = BTreeSet::new();
        for k in tables() {
            assert!(seen.insert((k.module, k.name)), "{} is there twice", k.name);
            assert_eq!(k.check(k.default).as_deref(), Ok(k.default), "{}", k.name);
            assert!(others::fixed(k.module, k.name).is_none(), "{} is also fixed", k.name);
            assert!(others::refused(k.module, k.name).is_none(), "{} is also refused", k.name);
        }
    }
}
