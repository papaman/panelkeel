//! Which calendar entries and contacts a client's question is about (RFC 4791,
//! 9.7, and RFC 6352, 10.5).
//!
//! An answer may hold a little too much, because clients look at the entries
//! again themselves, but never too little. So times in other time zones count
//! as up to 14 hours earlier or later, and an entry that repeats counts for
//! every time between its first and its last day.

use super::xml::{self, CALDAV, CARDDAV};
use axum::http::StatusCode;
use roxmltree::Node;

pub const VCARD: &str = "BEGIN:VCARD";
pub const VCALENDAR: &str = "BEGIN:VCALENDAR";

const DAY: i64 = 86_400;
const ZONE: i64 = 14 * 3600;
const MOST_DEPTH: usize = 8;

#[derive(Debug, Default)]
struct Line {
    name: String,
    value: String,
}

#[derive(Debug, Default)]
pub struct Component {
    name: String,
    lines: Vec<Line>,
    parts: Vec<Component>,
}

impl Component {
    /// Damaged text gives what can be understood of it. The result holds everything.
    pub fn read(text: &str) -> Self {
        let text = text.replace("\r\n", "\n").replace("\n ", "").replace("\n\t", "");
        let mut around = vec![];
        let mut now = Self::default();
        for line in text.lines() {
            let Some((name, value)) = split(line) else { continue };
            match name.as_str() {
                "BEGIN" if around.len() < MOST_DEPTH => {
                    let name = value.trim().to_ascii_uppercase();
                    around.push(std::mem::replace(&mut now, Self { name, ..Self::default() }));
                }
                "END" => now.close(&mut around),
                _ => now.lines.push(Line { name, value: value.into() }),
            }
        }
        while !around.is_empty() {
            now.close(&mut around);
        }
        now
    }

    fn close(&mut self, around: &mut Vec<Self>) {
        if let Some(outer) = around.pop() {
            let done = std::mem::replace(self, outer);
            self.parts.push(done);
        }
    }

    fn all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.lines.iter().filter(move |l| l.name == name).map(|l| l.value.trim())
    }

    fn one<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        self.all(name).next()
    }

    /// From when to when it can be, or nothing if it has no time.
    fn span(&self) -> Option<(i64, i64)> {
        let start = self.one("DTSTART").and_then(time);
        // For a task, its last day counts.
        let end = self.one("DTEND").or(self.one("DUE")).and_then(time);
        let (from, _) = start.or(end)?;
        let mut to = match (start, end) {
            (_, Some((_, to))) => to,
            // Without an end, a day at most (RFC 5545, 3.6.1).
            (Some((_, start)), None) => start + self.one("DURATION").and_then(duration).unwrap_or(DAY).max(0),
            (None, None) => return None,
        };
        let length = to - from;
        // Each day on which it repeats can have a line of its own.
        for date in self.all("RDATE").flat_map(|v| v.split(',')) {
            to = to.max(time(date).map_or(i64::MAX, |(_, t)| t + length));
        }
        for rule in self.all("RRULE") {
            let until = rule.split(';').find_map(|p| p.strip_prefix("UNTIL=")).and_then(time);
            to = to.max(until.map_or(i64::MAX, |(_, t)| t.saturating_add(length)));
        }
        Some((from, to))
    }

    fn is_in(&self, range: Range) -> bool {
        // What has no time, such as an alarm that depends on another line, may always be meant.
        self.span().is_none_or(|(from, to)| from < range.1 && to >= range.0)
    }
}

/// The name in capital letters, without its parameters, and the value.
fn split(line: &str) -> Option<(String, &str)> {
    let mut quoted = false;
    let at = line.find(|c| {
        quoted ^= c == '"';
        c == ':' && !quoted
    })?;
    let name = line[..at].split(';').next().unwrap_or_default();
    // `item1.EMAIL` groups the lines of a contact.
    Some((name.rsplit('.').next().unwrap_or(name).to_ascii_uppercase(), &line[at + 1..]))
}

/// Days since 1970 of a date in our calendar.
fn days(year: i64, month: i64, day: i64) -> i64 {
    // The year begins in March, so that the day that is not always there is the last one.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

/// `20260102`, `20260102T030405` or the same with `Z`: the first and the last second that it can be.
fn time(text: &str) -> Option<(i64, i64)> {
    let text = text.trim();
    let (text, exact) = text.strip_suffix('Z').map_or((text, false), |t| (t, true));
    // The first of a period.
    let (date, clock) = text.split('/').next()?.split_once('T').unwrap_or((text, "000000"));
    let digits = |t: &str, n: usize| t.len() == n && t.bytes().all(|b| b.is_ascii_digit());
    if !digits(date, 8) || !digits(clock, 6) {
        return None;
    }
    let number = |t: &str| t.parse::<i64>().unwrap_or(0);
    let (month, day) = (number(&date[4..6]), number(&date[6..]));
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let seconds = number(&clock[..2]) * 3600 + number(&clock[2..4]) * 60 + number(&clock[4..]);
    let at = days(number(&date[..4]), month, day) * DAY + seconds;
    Some(if exact { (at, at) } else { (at - ZONE, at + ZONE) })
}

/// `P1DT2H30M`, in seconds.
fn duration(text: &str) -> Option<i64> {
    let (sign, text) = text.strip_prefix('-').map_or((1, text.trim_start_matches('+')), |t| (-1, t));
    let (mut total, mut number) = (0i64, 0i64);
    for c in text.strip_prefix('P')?.chars() {
        let unit = match c {
            '0'..='9' => {
                number = number.saturating_mul(10).saturating_add(i64::from(u32::from(c) - u32::from('0')));
                continue;
            }
            'T' => continue,
            'W' => 7 * DAY,
            'D' => DAY,
            'H' => 3600,
            'M' => 60,
            'S' => 1,
            _ => return None,
        };
        // A hundred years are enough for an entry, and safe to add.
        total = total.saturating_add(number.saturating_mul(unit)).min(36_525 * DAY);
        number = 0;
    }
    Some(sign * total)
}

/// From the first second to the one after the last.
type Range = (i64, i64);

fn range(node: Node<'_, '_>) -> Result<Option<Range>, StatusCode> {
    let Some(range) = xml::child(node, CALDAV, "time-range") else { return Ok(None) };
    let read = |name: &str, missing: i64| match range.attribute(name) {
        None => Ok(missing),
        Some(text) => time(text).map(|(at, _)| at).ok_or(StatusCode::BAD_REQUEST),
    };
    let range = (read("start", i64::MIN)?, read("end", i64::MAX)?);
    if range.0 < range.1 { Ok(Some(range)) } else { Err(StatusCode::BAD_REQUEST) }
}

/// What a part, or a line of it, must be.
pub struct Filter {
    name: String,
    /// It must not be there.
    absent: bool,
    range: Option<Range>,
    parts: Vec<Filter>,
    lines: Vec<LineFilter>,
}

struct LineFilter {
    name: String,
    absent: bool,
    range: Option<Range>,
    texts: Vec<Text>,
    /// Every text, or one of them.
    every: bool,
}

struct Text {
    /// In small letters: every collation that is offered ignores the difference.
    text: String,
    kind: Match,
    not: bool,
}

enum Match {
    Equals,
    Contains,
    Begins,
    Ends,
}

impl Text {
    fn read(node: Node<'_, '_>) -> Result<Self, StatusCode> {
        let kind = match node.attribute("match-type").unwrap_or("contains") {
            "equals" => Match::Equals,
            "contains" => Match::Contains,
            "starts-with" => Match::Begins,
            "ends-with" => Match::Ends,
            _ => return Err(StatusCode::BAD_REQUEST),
        };
        let text = node.text().unwrap_or_default().to_lowercase();
        Ok(Self { text, kind, not: node.attribute("negate-condition") == Some("yes") })
    }

    fn fits(&self, value: &str) -> bool {
        let value = value.to_lowercase();
        let text = self.text.as_str();
        self.not
            != match self.kind {
                Match::Equals => value == text,
                Match::Contains => value.contains(text),
                Match::Begins => value.starts_with(text),
                Match::Ends => value.ends_with(text),
            }
    }
}

impl LineFilter {
    /// Conditions about parameters are left out, so the answer can hold too much.
    fn read(node: Node<'_, '_>, space: &str) -> Result<Self, StatusCode> {
        let texts = node.children().filter(|n| xml::is(*n, space, "text-match"));
        Ok(Self {
            name: node.attribute("name").ok_or(StatusCode::BAD_REQUEST)?.to_ascii_uppercase(),
            absent: xml::child(node, space, "is-not-defined").is_some(),
            range: range(node)?,
            texts: texts.map(Text::read).collect::<Result<_, _>>()?,
            every: node.attribute("test") == Some("allof"),
        })
    }

    fn fits(&self, part: &Component) -> bool {
        let mut values = part.all(&self.name).peekable();
        if self.absent || values.peek().is_none() {
            return self.absent && values.peek().is_none();
        }
        let is = |value: &str| {
            let in_range = self.range.is_none_or(|r| time(value).is_none_or(|(from, to)| from < r.1 && to >= r.0));
            let mut texts = self.texts.iter();
            let text = if self.every { texts.all(|t| t.fits(value)) } else { texts.any(|t| t.fits(value)) };
            in_range && (self.texts.is_empty() || text)
        };
        values.any(is)
    }
}

impl Filter {
    /// From the element `filter` of `calendar-query`.
    pub fn read(node: Node<'_, '_>) -> Result<Self, StatusCode> {
        let mut parts = node.children().filter(|n| xml::is(*n, CALDAV, "comp-filter"));
        let first = parts.next().ok_or(StatusCode::BAD_REQUEST)?;
        Self::part(first)
    }

    fn part(node: Node<'_, '_>) -> Result<Self, StatusCode> {
        let inside = |name: &'static str| node.children().filter(move |n| xml::is(*n, CALDAV, name));
        Ok(Self {
            name: node.attribute("name").ok_or(StatusCode::BAD_REQUEST)?.to_ascii_uppercase(),
            absent: xml::child(node, CALDAV, "is-not-defined").is_some(),
            range: range(node)?,
            parts: inside("comp-filter").map(Self::part).collect::<Result<_, _>>()?,
            lines: inside("prop-filter").map(|n| LineFilter::read(n, CALDAV)).collect::<Result<_, _>>()?,
        })
    }

    /// Whether `around` has such a part.
    pub fn fits(&self, around: &Component) -> bool {
        let mut named = around.parts.iter().filter(|p| p.name == self.name);
        if self.absent {
            return named.next().is_none();
        }
        named.any(|part| {
            self.range.is_none_or(|r| part.is_in(r))
                && self.parts.iter().all(|f| f.fits(part))
                && self.lines.iter().all(|f| f.fits(part))
        })
    }
}

/// The filter of `addressbook-query`.
pub struct Contacts {
    lines: Vec<LineFilter>,
    every: bool,
}

impl Contacts {
    pub fn read(node: Node<'_, '_>) -> Result<Self, StatusCode> {
        let lines = node.children().filter(|n| xml::is(*n, CARDDAV, "prop-filter"));
        let lines = lines.map(|n| LineFilter::read(n, CARDDAV)).collect::<Result<_, _>>()?;
        Ok(Self { lines, every: node.attribute("test") == Some("allof") })
    }

    pub fn fits(&self, all: &Component) -> bool {
        let Some(card) = all.parts.iter().find(|p| p.name == "VCARD") else { return false };
        let mut lines = self.lines.iter();
        self.lines.is_empty() || if self.every { lines.all(|l| l.fits(card)) } else { lines.any(|l| l.fits(card)) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(lines: &str) -> Component {
        Component::read(&format!("{VCALENDAR}\r\nBEGIN:VEVENT\r\n{lines}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n"))
    }

    fn filter(inner: &str) -> Filter {
        let text = format!(
            r#"<filter xmlns="{CALDAV}"><comp-filter name="VCALENDAR"><comp-filter name="VEVENT">{inner}</comp-filter></comp-filter></filter>"#
        );
        Filter::read(xml::parse(&text).unwrap().root_element()).unwrap()
    }

    #[test]
    fn times_are_right() {
        assert_eq!(time("19700101T000000Z"), Some((0, 0)));
        assert_eq!(time("20240229T120000Z"), Some((1_709_208_000, 1_709_208_000)));
        assert_eq!(time("20261223"), Some((1_798_000_000 - 16_000 - ZONE, 1_798_000_000 - 16_000 + ZONE)));
        for bad in ["", "2026", "20261323", "20260100", "2026-1-1", "20260101T1", "é0260101"] {
            assert_eq!(time(bad), None, "{bad}");
        }
        assert_eq!(duration("P1DT2H30M"), Some(95_400));
        assert_eq!((duration("-PT15M"), duration("P2W"), duration("1D")), (Some(-900), Some(14 * DAY), None));
        assert!(duration("P99999999999999999999D").is_some());
    }

    #[test]
    fn a_time_range_finds_every_entry_in_it() {
        let march = filter(r#"<time-range start="20260301T000000Z" end="20260401T000000Z"/>"#);
        let fits = |lines: &str| march.fits(&event(lines));
        assert!(fits("DTSTART:20260315T100000Z\r\nDTEND:20260315T110000Z"));
        assert!(!fits("DTSTART:20260415T100000Z\r\nDTEND:20260415T110000Z"));
        assert!(!fits("DTSTART:20260115T100000Z\r\nDURATION:PT1H"));
        assert!(fits("DTSTART:20260115T100000Z\r\nDURATION:P60D"));
        assert!(fits("DTSTART;TZID=\"A:B\":20260401T050000"), "another time zone");
        assert!(fits("DTSTART:20200101T100000Z\r\nRRULE:FREQ=YEARLY"));
        assert!(!fits("DTSTART:20200101T100000Z\r\nRRULE:FREQ=YEARLY;UNTIL=20250101T000000Z"));
        assert!(!fits("DTSTART:20270101T100000Z\r\nRRULE:FREQ=YEARLY"));
        assert!(fits("DTSTART:20250101T100000Z\r\nRDATE:20250201T100000Z,20260310T100000Z"));
        assert!(fits("SUMMARY:nothing"));
    }

    #[test]
    fn lines_are_compared() {
        let text = |inner: &str| filter(&format!(r#"<prop-filter name="SUMMARY">{inner}</prop-filter>"#));
        let entry = event("SUMMARY;LANGUAGE=en:A long\r\n  Meeting");
        assert!(text("<text-match>LONG meet</text-match>").fits(&entry), "over two lines");
        assert!(!text(r#"<text-match negate-condition="yes">meeting</text-match>"#).fits(&entry));
        assert!(!text("<is-not-defined/>").fits(&entry) && text("<is-not-defined/>").fits(&event("X:1")));
        assert!(text("").fits(&entry) && !text("").fits(&event("X:1")));
        let tasks = format!(
            r#"<filter xmlns="{CALDAV}"><comp-filter name="VCALENDAR"><comp-filter name="VTODO"/></comp-filter></filter>"#
        );
        assert!(!Filter::read(xml::parse(&tasks).unwrap().root_element()).unwrap().fits(&entry));
    }

    #[test]
    fn contacts_are_found() {
        let card = Component::read("BEGIN:VCARD\nFN:Ann Lee\nitem1.EMAIL;TYPE=x:ann@a.example\nEND:VCARD\n");
        let find = |test: &str, name: &str, mail: &str| {
            let text = format!(
                r#"<filter xmlns="{CARDDAV}" test="{test}"><prop-filter name="FN"><text-match match-type="starts-with">{name}</text-match></prop-filter>
                <prop-filter name="EMAIL"><text-match match-type="ends-with">{mail}</text-match></prop-filter></filter>"#
            );
            Contacts::read(xml::parse(&text).unwrap().root_element()).unwrap().fits(&card)
        };
        assert!(find("allof", "ann", "A.example") && find("anyof", "bob", "a.example"));
        assert!(!find("allof", "bob", "a.example") && !find("anyof", "bob", "b.example"));
    }
}
