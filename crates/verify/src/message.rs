//! What the program has to know about a message. Everything here comes from strangers.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use regex::Regex;
use std::sync::LazyLock;

/// No quotes, no comments, nothing that a shell, a header or a list of addresses could read as something else.
static ADDRESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252}[A-Za-z0-9])?")
        .expect("a constant")
});

pub struct Headers(Vec<(String, String)>);

impl Headers {
    pub fn read(message: &[u8]) -> Self {
        let text = String::from_utf8_lossy(message);
        let mut all: Vec<(String, String)> = vec![];
        for line in text.split('\n').map(|l| l.trim_end_matches('\r')) {
            if line.is_empty() {
                break;
            }
            if line.starts_with([' ', '\t']) {
                if let Some((_, value)) = all.last_mut() {
                    value.push(' ');
                    value.push_str(line.trim());
                }
            } else if let Some((name, value)) = line.split_once(':') {
                all.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
            }
        }
        Self(all)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    pub fn has(&self, prefix: &str) -> bool {
        self.0.iter().any(|(n, _)| n.starts_with(prefix))
    }

    pub fn subject(&self) -> String {
        words(self.get("subject").unwrap_or_default())
    }

    /// Who wrote it, as the message says.
    pub fn from(&self) -> Option<String> {
        addresses(self.get("from")?).pop()
    }

    pub fn people(&self, names: &[&str]) -> Vec<String> {
        let mine = self.0.iter().filter(|(n, _)| names.contains(&n.as_str()));
        mine.flat_map(|(_, v)| addresses(v)).collect()
    }

    /// Sent by a program or to many people. An answer to it helps nobody, and could go round in circles.
    pub fn automatic(&self) -> bool {
        self.get("auto-submitted").is_some_and(|v| !v.eq_ignore_ascii_case("no"))
            || self.has("list-")
            || self.has("x-autoreply")
            || self.has("x-auto-response-suppress")
            || self
                .get("precedence")
                .is_some_and(|v| ["bulk", "list", "junk"].iter().any(|w| v.eq_ignore_ascii_case(w)))
    }

    /// In points. Exim writes ten times as many.
    pub fn spam_score(&self) -> Option<f64> {
        self.get("x-spam-score")?.parse::<i32>().ok().map(|n| f64::from(n) / 10.0)
    }

    pub fn is_spam(&self) -> bool {
        self.get("x-spam-status").is_some_and(|v| v.starts_with("Yes"))
    }

    /// For the templates, one line each.
    pub fn text(&self) -> String {
        let lines = self.0.iter().map(|(n, v)| format!("{n}: {}\n", plain(v)));
        let mut text: String = lines.collect();
        let end = (0..=text.len().min(8 << 10)).rev().find(|n| text.is_char_boundary(*n)).unwrap_or(0);
        text.truncate(end);
        text
    }
}

/// The addresses in a header, in lower case. In `"a@b" <c@d>` only the last one counts.
pub fn addresses(text: &str) -> Vec<String> {
    let mut all = vec![];
    for part in text.split(',') {
        let part = part.rsplit_once('<').map_or(part, |(_, a)| a);
        all.extend(ADDRESS.find(part).map(|m| m.as_str().to_ascii_lowercase()));
    }
    all
}

/// Exactly one address, and nothing else.
pub fn is_address(text: &str) -> bool {
    text.len() <= 254 && !text.starts_with('-') && ADDRESS.find(text).is_some_and(|m| m.as_str() == text)
}

/// One line without control characters.
pub fn plain(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect::<String>().trim().to_owned()
}

/// Reads `=?utf-8?B?...?=`. What it does not know stays as it is.
fn words(text: &str) -> String {
    static WORD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"=\?([\w-]+)(?:\*[\w-]*)?\?([BbQq])\?([^?\s]*)\?=(?:\s+(=\?))?").expect("a constant")
    });
    let mut text = text.to_owned();
    // The space between two words is not part of the text, so one word is read at a time.
    while let Some(m) = WORD.captures(&text) {
        let Some(decoded) = decode(&m[1], &m[2], &m[3]) else { break };
        let end = m.get(4).or(m.get(0)).map_or(0, |g| if m.get(4).is_some() { g.start() } else { g.end() });
        let start = m.get(0).map_or(0, |g| g.start());
        text.replace_range(start..end, &decoded.replace("=?", "= ?"));
    }
    plain(&text)
}

fn decode(charset: &str, how: &str, data: &str) -> Option<String> {
    let bytes = if how.eq_ignore_ascii_case("b") {
        STANDARD.decode(data).ok()?
    } else {
        let mut out = vec![];
        let mut rest = data.bytes();
        while let Some(b) = rest.next() {
            out.push(match b {
                b'_' => b' ',
                b'=' => u8::from_str_radix(&String::from_utf8(vec![rest.next()?, rest.next()?]).ok()?, 16).ok()?,
                other => other,
            });
        }
        out
    };
    match charset.to_ascii_lowercase().as_str() {
        "utf-8" | "us-ascii" => Some(String::from_utf8_lossy(&bytes).into_owned()),
        "iso-8859-1" => Some(bytes.iter().map(|b| char::from(*b)).collect()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_of_strangers() {
        let h = Headers::read(
            b"From: \"boss@good.example\" <Evil@Bad.example>\r\nSubject: =?utf-8?Q?caf=C3=A9?=\r\n =?utf-8?B?ISE=?= x\r\nTo: a@b.example,\r\n\tC <c@d.example>\r\nX-Spam-Score: -31\r\n\r\nFrom: not@this.example\r\n",
        );
        assert_eq!(h.from().as_deref(), Some("evil@bad.example"));
        assert_eq!(h.subject(), "caf\u{e9}!! x");
        assert_eq!(h.people(&["to", "cc"]), ["a@b.example", "c@d.example"]);
        assert_eq!(h.spam_score(), Some(-3.1));
        assert!(!h.automatic());
        assert!(Headers::read(b"List-Id: x\n\n").automatic());
        assert!(!Headers::read(b"Auto-Submitted: no\n\n").automatic());
        // A word that decodes to another word is not read again.
        assert_eq!(Headers::read(b"Subject: =?utf-8?B?PT91dGYtOD9RP3g/PQ==?=\n\n").subject(), "= ?utf-8?Q?x?=");
    }

    #[test]
    fn one_address_and_nothing_else() {
        assert!(is_address("a.b+c@d.example"));
        for bad in [
            "",
            "a",
            "-bp@d.example",
            "a@b.example c",
            "a@b.example\nBcc: x@y.example",
            "<a@b.example>",
            "a@-b.example",
        ] {
            assert!(!is_address(bad), "{bad}");
        }
    }
}
