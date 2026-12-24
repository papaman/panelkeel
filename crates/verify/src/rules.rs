//! The three lists of a mailbox: a field and a pattern on each line.

use crate::message::Headers;
use regex::{Regex, RegexBuilder};

pub const MOST_RULES: usize = 5000;
const MOST_LINE: usize = 500;

pub struct Rule {
    field: String,
    pattern: Regex,
}

impl Rule {
    pub fn read(line: &str) -> Result<Self, String> {
        let shown = line.escape_debug();
        let (field, pattern) = line.trim().split_once(char::is_whitespace).unwrap_or_default();
        let field = field.to_ascii_lowercase();
        // The documentation shows only `from`. These are what its screen speaks of.
        if !["from", "to", "subject"].contains(&field.as_str()) || pattern.trim().is_empty() {
            return Err(format!("“{shown}” is not a rule. Write “from”, “to” or “subject”, a space, and a pattern."));
        }
        if line.len() > MOST_LINE || line.contains(['\n', '\r', '\0']) {
            return Err(format!("A rule is one line of at most {MOST_LINE} characters."));
        }
        let pattern = RegexBuilder::new(pattern.trim()).case_insensitive(true).size_limit(1 << 20).build();
        let pattern = pattern.map_err(|_| format!("The pattern in “{shown}” is not one that this server can use."))?;
        Ok(Self { field, pattern })
    }

    fn fits(&self, sender: &str, h: &Headers) -> bool {
        match self.field.as_str() {
            // Undocumented which of the two. The first is who gets the answers, the second who the reader sees.
            "from" => self.pattern.is_match(sender) || h.from().is_some_and(|f| self.pattern.is_match(&f)),
            "to" => h.people(&["to", "cc"]).iter().any(|a| self.pattern.is_match(a)),
            _ => self.pattern.is_match(&h.subject()),
        }
    }
}

/// The account can also write the file itself, so what is no rule is left out.
pub fn any_fits(lines: &[String], sender: &str, h: &Headers) -> bool {
    lines.iter().filter_map(|l| Rule::read(l).ok()).any(|r| r.fits(sender, h))
}

/// A rule for one address and no other.
pub fn for_address(address: &str) -> String {
    format!("from ^{}$", regex::escape(address).replace('@', "\\@"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_fit_what_they_name() {
        let h = Headers::read(b"From: Bob <bob@b.example>\nTo: me@a.example\nSubject: Cheap watches\n\n");
        let fits = |rule: &str, sender: &str| any_fits(&[rule.into()], sender, &h);
        assert!(fits("from bob\\@b\\.example", ""));
        assert!(fits(&for_address("x.y+z@c.example"), "x.y+z@c.example"));
        assert!(!fits(&for_address("x.y@c.example"), "xay@c.example") && !fits(&for_address("b@b.example"), ""));
        assert!(fits("Subject CHEAP", "") && fits("to ^me@", "") && !fits("subject bob", ""));
        for bad in ["bob@b.example", "from", "body x", "from (", "from (?=x)", "from a\nfrom b"] {
            assert!(Rule::read(bad).is_err(), "{bad}");
        }
    }
}
