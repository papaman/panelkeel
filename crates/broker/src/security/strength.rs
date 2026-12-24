//! How hard a password is to guess, from 0 to 100, and what is asked for.

use crate::{Caller, Inner, reject, system};
use panelkeel_proto::Failure;
use panelkeel_proto::security::{Reply, StrengthOp, Use};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// For every use without a value of its own. The setup asks for 65.
    default: u8,
    uses: BTreeMap<Use, u8>,
}

impl State {
    pub(super) fn lowest(&self) -> u8 {
        self.uses.values().copied().fold(self.default, u8::min)
    }
}

/// Parts of the passwords that people choose most. Guessing starts with these.
const COMMON: &[&str] = &[
    "password",
    "passwort",
    "passw",
    "admin",
    "administrator",
    "root",
    "letmein",
    "welcome",
    "login",
    "master",
    "monkey",
    "dragon",
    "football",
    "baseball",
    "sunshine",
    "princess",
    "shadow",
    "superman",
    "batman",
    "iloveyou",
    "trustno",
    "starwars",
    "hello",
    "freedom",
    "whatever",
    "michael",
    "jordan",
    "secret",
    "changeme",
    "default",
    "server",
    "hosting",
    "webmaster",
    "qwerty",
    "qwertz",
    "azerty",
    "asdf",
    "zxcv",
    "summer",
    "winter",
    "spring",
    "autumn",
    "test",
    "demo",
    "user",
    "guest",
    "love",
    "money",
    "computer",
    "internet",
    "samsung",
    "google",
];
/// Neighbours on a keyboard, in the alphabet and among numbers.
const ROWS: &[&str] =
    &["abcdefghijklmnopqrstuvwxyz", "01234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm", "qwertzuiop", "azertyuiop"];

/// The answer is an estimate of the guesses it takes: 100 stands for 2 to the
/// power of 72, more than anyone can try against a stored password.
pub(crate) fn measure(password: &str) -> u8 {
    let mut kinds = [false; 5];
    for c in password.chars() {
        let kind = match c {
            'a'..='z' => 0,
            'A'..='Z' => 1,
            '0'..='9' => 2,
            c if c.is_ascii() => 3,
            _ => 4,
        };
        kinds[kind] = true;
    }
    let pool: f64 = kinds.iter().zip([26.0, 26.0, 10.0, 33.0, 100.0]).filter(|(k, _)| **k).map(|(_, n)| n).sum();
    let bits = pool.max(1.0).log2();

    // Guessing programs know that 4 stands for a, and so on.
    let plain = |c: char| match c.to_ascii_lowercase() {
        '4' | '@' => 'a',
        '3' => 'e',
        '1' | '!' => 'i',
        '0' => 'o',
        '5' | '$' => 's',
        '7' => 't',
        c => c,
    };
    let typed: Vec<char> = password.chars().map(|c| c.to_ascii_lowercase()).collect();
    let read: Vec<char> = password.chars().map(plain).collect();
    let next = |a: char, b: char| {
        a == b || ROWS.iter().any(|r| r.find(a).zip(r.find(b)).is_some_and(|(x, y)| x.abs_diff(y) == 1))
    };
    let (mut total, mut at) = (0.0, 0);
    while at < typed.len() {
        // A known word counts like two characters, however long it is.
        let word = |text: &[char]| {
            COMMON.iter().filter(|w| w.chars().eq(text[at..].iter().copied().take(w.len()))).map(|w| w.len()).max()
        };
        if let Some(length) = word(&read).max(word(&typed)) {
            total += 2.0 * bits;
            at += length;
            continue;
        }
        // The same part again adds almost nothing.
        let repeated = (3..=(typed.len() - at))
            .rev()
            .find(|n| at >= *n && typed[..at].windows(*n).any(|w| w == &typed[at..at + n]));
        if let Some(length) = repeated {
            total += bits;
            at += length;
            continue;
        }
        let run = 1 + typed[at..].windows(2).take_while(|w| next(w[0], w[1])).count();
        if run >= 3 {
            total += 1.5 * bits;
            at += run;
            continue;
        }
        // A year is one of about a hundred.
        if typed[at..].len() >= 4 && matches!((typed[at], typed[at + 1]), ('1', '9') | ('2', '0')) {
            let year = typed[at..at + 4].iter().all(char::is_ascii_digit);
            if year {
                total += 7.0;
                at += 4;
                continue;
            }
        }
        total += bits;
        at += 1;
    }
    (total / 72.0 * 100.0).clamp(0.0, 100.0) as u8
}

fn required<S>(inner: &Inner<S>, for_what: Use) -> u8 {
    let s = &inner.store.state.security.strength;
    // The documentation has one value for mail, FTP and web disk accounts.
    let shared = matches!(for_what, Use::Pop | Use::Webdisk).then_some(Use::Virtual);
    let mine = s.uses.get(&for_what).or_else(|| shared.and_then(|u| s.uses.get(&u)));
    mine.copied().unwrap_or(s.default)
}

/// Every place that sets a password calls this, after `validate::password`.
pub(crate) fn require<S>(inner: &Inner<S>, for_what: Use, password: &str) -> Result<(), Failure> {
    let (has, needs) = (measure(password), required(inner, for_what));
    if has >= needs {
        return Ok(());
    }
    reject(format!(
        "This password is too easy to guess: its strength is {has}, and {needs} is needed. Make it longer, and avoid common words and rows of keys."
    ))
}

pub(super) fn run<S: system::System>(inner: &mut Inner<S>, caller: &Caller, op: StrengthOp) -> Result<Reply, Failure> {
    match op {
        // Tells nothing about anyone.
        StrengthOp::Measure(password) if password.0.len() <= 1024 => Ok(Reply::Strength(measure(&password.0))),
        StrengthOp::Measure(_) => reject("This is too long for a password."),
        // Everyone who chooses a password needs to know.
        StrengthOp::Read => {
            let uses = Use::ALL.iter().map(|(name, u)| (name.to_string(), required(inner, *u))).collect();
            Ok(Reply::Strengths { everything: inner.store.state.security.strength.default, uses })
        }
        StrengthOp::Set(values) => {
            caller.need("all")?;
            if values.iter().any(|(_, v)| v.is_some_and(|v| v > 100)) {
                return reject("A strength is a number from 0 to 100.");
            }
            inner.save(|s| {
                let mine = &mut s.security.strength;
                for (what, value) in values {
                    // Documented: rounded up to the next multiple of 5.
                    match (what, value.map(|v| v.div_ceil(5) * 5)) {
                        (None, value) => mine.default = value.unwrap_or(0),
                        (Some(u), Some(value)) => _ = mine.uses.insert(u, value),
                        (Some(u), None) => _ = mine.uses.remove(&u),
                    }
                }
            })?;
            Ok(Reply::Done)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn easy_passwords_are_weak_and_long_random_ones_strong() {
        for (password, most) in [
            ("", 0),
            ("password", 15),
            ("P@ssw0rd1", 30),
            ("Password2024!", 45),
            ("12345678", 10),
            ("qwertyuiop", 25),
            ("aaaaaaaaaaaa", 15),
            ("Summer2025!", 45),
            ("abcabcabcabcabc", 35),
            ("hunter", 45),
        ] {
            assert!(measure(password) <= most, "{password}: {}", measure(password));
        }
        for (password, least) in [
            ("kT9#vQ2!mZ", 85),
            ("correct horse battery staple", 90),
            ("x7Kp2mQr9wLz", 95),
            ("ώρα καλή στην πρύμνη", 95),
        ] {
            assert!(measure(password) >= least, "{password}: {}", measure(password));
        }
    }
}
