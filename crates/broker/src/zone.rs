//! The text of a zone file: reading, checking and changing it.
//!
//! The text is the stored truth, because the API names records by their line.
//! A change therefore touches only the lines of the records it names. Callers'
//! values never reach the text as they are: each one is parsed for its record
//! type and written again, so none can add a line, a record or a directive.

use panelkeel_proto::dns::{Line, LineKind, Record as Input, StoredRecord};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;

pub mod template;
pub use template::Defaults;

/// Enough for thousands of records, and small enough to keep in the state file.
const MAX_ZONE: usize = 256 << 10;
const MAX_TXT: usize = 8 << 10;
/// The documented defaults of the `TTL` and `NSTTL` settings.
const TTL: u32 = 14400;
const NS_TTL: u32 = 86400;

/// Types that callers may write. PowerDNS has others that run code (LUA) or make
/// the server ask other servers (ALIAS), so this must stay a list of what is allowed.
const TYPES: &[&str] = &["A", "AAAA", "CAA", "CNAME", "DS", "MX", "NS", "PTR", "SOA", "SRV", "TXT"];

type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, PartialEq)]
struct Token {
    text: Vec<u8>,
    quoted: bool,
    span: Range<usize>,
}

#[derive(Debug, Clone, PartialEq)]
struct Record {
    name: String,
    ttl: u32,
    rtype: String,
    data: Vec<Token>,
}

#[derive(Debug, Clone, PartialEq)]
enum Item {
    Blank,
    Comment,
    Control,
    Record(Record),
}

#[derive(Debug, Clone, PartialEq)]
struct Entry {
    /// The lines it takes, counted from 0.
    lines: Range<usize>,
    span: Range<usize>,
    item: Item,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Zone {
    /// Without the final period.
    name: String,
    text: String,
    entries: Vec<Entry>,
}

// ---- reading ----

/// A line, or several that parentheses join.
struct Row {
    lines: Range<usize>,
    span: Range<usize>,
    tokens: Vec<Token>,
}

/// Splits the text into its rows.
fn tokenize(text: &str) -> Result<Vec<Row>> {
    let b = text.as_bytes();
    let (mut at, mut line) = (0, 0);
    let mut out = vec![];
    while at < b.len() {
        let (start, first_line) = (at, line);
        let mut tokens: Vec<Token> = vec![];
        let mut open = false;
        loop {
            match b.get(at) {
                None if open => return Err(format!("Line {}: a parenthesis is never closed.", first_line + 1)),
                None => break,
                Some(b'\n') => {
                    line += 1;
                    at += 1;
                    if !open {
                        break;
                    }
                }
                Some(b' ' | b'\t' | b'\r') => at += 1,
                Some(b';') => at += b[at..].iter().take_while(|c| **c != b'\n').count(),
                Some(c @ (b'(' | b')')) => {
                    if open == (*c == b'(') {
                        return Err(format!("Line {}: the parentheses do not match.", line + 1));
                    }
                    open = !open;
                    at += 1;
                }
                Some(c) => {
                    let quoted = *c == b'"';
                    let from = at;
                    at += quoted as usize;
                    let mut word = vec![];
                    loop {
                        match b.get(at) {
                            Some(b'"') if quoted => {
                                at += 1;
                                break;
                            }
                            None | Some(b'\n') if quoted => {
                                return Err(format!("Line {}: a quoted text is never closed.", line + 1));
                            }
                            None | Some(b' ' | b'\t' | b'\r' | b'\n' | b';' | b'(' | b')' | b'"') if !quoted => break,
                            Some(b'\\') => {
                                let (byte, used) =
                                    escape(&b[at + 1..]).ok_or(format!("Line {}: a bad escape.", line + 1))?;
                                word.push(byte);
                                at += 1 + used;
                            }
                            Some(c) => {
                                word.push(*c);
                                at += 1;
                            }
                            None => break,
                        }
                    }
                    tokens.push(Token { text: word, quoted, span: from..at });
                }
            }
        }
        out.push(Row { lines: first_line..line.max(first_line + 1), span: start..at, tokens });
    }
    Ok(out)
}

/// The byte that `\X` or `\DDD` stands for, and the length after the backslash.
fn escape(rest: &[u8]) -> Option<(u8, usize)> {
    match rest {
        [a, b, c, ..] if a.is_ascii_digit() => {
            let digit = |d: &u8| d.is_ascii_digit().then(|| (d - b'0') as u32);
            let n = digit(a)? * 100 + digit(b)? * 10 + digit(c)?;
            Some((u8::try_from(n).ok()?, 3))
        }
        [c, ..] if !c.is_ascii_digit() && *c != b'\n' => Some((*c, 1)),
        _ => None,
    }
}

impl Zone {
    /// Reads a zone file. Not supported: `$ORIGIN`, `$INCLUDE`, `$GENERATE`,
    /// records without a name, and times such as `1h`.
    pub fn parse(name: &str, text: &str) -> Result<Self> {
        let mut entries = vec![];
        let mut default_ttl = None;
        for Row { lines, span, tokens } in tokenize(text)? {
            let place = lines.start + 1;
            let raw = &text[span.clone()];
            let item = match tokens.first() {
                None if raw.contains(';') => Item::Comment,
                None => Item::Blank,
                Some(t) if !t.quoted && raw.starts_with('$') => {
                    let ttl = tokens.get(1).and_then(|t| std::str::from_utf8(&t.text).ok()?.parse().ok());
                    if t.text != b"$TTL" || tokens.len() != 2 || ttl.is_none() {
                        return Err(format!("Line {place}: this directive is not supported."));
                    }
                    default_ttl = ttl;
                    Item::Control
                }
                Some(_) if raw.starts_with([' ', '\t', '\r', '(']) => {
                    return Err(format!("Line {place}: the record has no name."));
                }
                Some(_) => {
                    Item::Record(Self::record(name, tokens, default_ttl).map_err(|e| format!("Line {place}: {e}"))?)
                }
            };
            entries.push(Entry { lines, span, item });
        }
        let zone = Self { name: name.into(), text: text.into(), entries };
        zone.check()?;
        Ok(zone)
    }

    fn record(zone: &str, tokens: Vec<Token>, default_ttl: Option<u32>) -> Result<Record> {
        let mut rest = tokens.into_iter().peekable();
        let word = |t: &Token| String::from_utf8(t.text.clone()).ok().filter(|_| !t.quoted);
        let owner = rest.next().as_ref().and_then(word).ok_or("the name is not valid.")?;
        let name = owner_name(&owner, zone)?;
        let mut ttl = None;
        while let Some(t) = rest.peek().and_then(word) {
            if t.eq_ignore_ascii_case("IN") {
            } else if let (None, Ok(n)) = (ttl, t.parse()) {
                ttl = Some(n);
            } else {
                break;
            }
            rest.next();
        }
        let rtype = rest.next().as_ref().and_then(word).ok_or("the record has no type.")?.to_ascii_uppercase();
        let ttl = ttl.or(default_ttl).ok_or("the record has no TTL.")?;
        Ok(Record { name, ttl, rtype, data: rest.collect() })
    }

    /// Without the final period, in the order of the zone.
    pub fn names(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        self.records().filter(|(_, r)| seen.insert(&r.name)).map(|(_, r)| r.name.clone()).collect()
    }

    /// The name servers that the zone names for itself.
    pub fn nameservers(&self) -> Vec<String> {
        let own = self.records().filter(|(_, r)| r.rtype == "NS" && r.name == self.name);
        own.filter_map(|(_, r)| String::from_utf8(self.shown(r).into_iter().next()?).ok())
            .map(|n| n.trim_end_matches('.').to_owned())
            .collect()
    }

    /// Without the final period.
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    fn records(&self) -> impl Iterator<Item = (&Entry, &Record)> {
        self.entries.iter().filter_map(|e| match &e.item {
            Item::Record(r) => Some((e, r)),
            _ => None,
        })
    }

    /// The rules for the zone as a whole.
    fn check(&self) -> Result<()> {
        if self.text.len() > MAX_ZONE {
            return Err("The zone is too large.".into());
        }
        let mut names: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for (_, r) in self.records() {
            names.entry(&r.name).or_default().push(&r.rtype);
            let data: Vec<_> = r.data.iter().map(|t| &t.text).collect();
            if !seen.insert((&r.name, &r.rtype, data)) {
                return Err(format!("The same {} record for “{}” exists already.", r.rtype, r.name));
            }
        }
        for (name, types) in &names {
            if types.contains(&"CNAME") && types.len() > 1 {
                return Err(format!("“{name}” has a CNAME record, so it cannot have other records."));
            }
        }
        let count = |t| self.records().filter(|(_, r)| r.rtype == t).count();
        let top = names.get(self.name.as_str()).cloned().unwrap_or_default();
        if count("SOA") != 1 || !top.contains(&"SOA") {
            return Err("A zone needs exactly one SOA record, for the domain itself.".into());
        }
        if !top.contains(&"NS") {
            return Err("A zone needs an NS record for the domain itself.".into());
        }
        self.soa_serial().map(|_| ())
    }

    fn soa_serial(&self) -> Result<(u32, Range<usize>)> {
        let (_, soa) = self.records().find(|(_, r)| r.rtype == "SOA").ok_or("The zone has no SOA record.")?;
        let token = soa.data.get(2).filter(|_| soa.data.len() == 7).ok_or("The SOA record is not complete.")?;
        let serial = std::str::from_utf8(&token.text).ok().and_then(|t| t.parse().ok());
        Ok((serial.ok_or("The SOA record has no valid serial number.")?, token.span.clone()))
    }

    pub fn serial(&self) -> u32 {
        self.soa_serial().map_or(0, |(n, _)| n)
    }

    /// Data as the API shows it: host names complete, everything else as stored.
    fn shown(&self, r: &Record) -> Vec<Vec<u8>> {
        let hosts: &[usize] = match r.rtype.as_str() {
            "CNAME" | "NS" | "PTR" => &[0],
            "MX" => &[1],
            "SRV" => &[3],
            "SOA" => &[0, 1],
            _ => &[],
        };
        let one = |(i, t): (usize, &Token)| {
            let host = std::str::from_utf8(&t.text).ok().filter(|_| hosts.contains(&i));
            host.and_then(|h| host_name(h, &self.name).ok()).map_or_else(|| t.text.clone(), String::into_bytes)
        };
        r.data.iter().enumerate().map(one).collect()
    }

    pub fn lines(&self) -> Vec<Line> {
        let kind = |e: &Entry| {
            let text_b64 = base64(self.text[e.span.clone()].trim_end_matches(['\r', '\n']).as_bytes());
            Some(match &e.item {
                // Undocumented: the published types have no place for an empty line.
                Item::Blank => return None,
                Item::Comment => LineKind::Comment { text_b64 },
                Item::Control => LineKind::Control { text_b64 },
                Item::Record(r) => LineKind::Record {
                    dname_b64: base64(format!("{}.", r.name).as_bytes()),
                    ttl: r.ttl,
                    record_type: r.rtype.clone(),
                    data_b64: self.shown(r).iter().map(|d| base64(d)).collect(),
                },
            })
        };
        self.entries.iter().filter_map(|e| Some(Line { line_index: e.lines.start as u32, kind: kind(e)? })).collect()
    }

    pub fn stored(&self) -> Vec<StoredRecord> {
        self.records()
            .map(|(e, r)| StoredRecord {
                line_index: e.lines.start as u32,
                lines: e.lines.len() as u32,
                name: format!("{}.", r.name),
                ttl: r.ttl,
                record_type: r.rtype.clone(),
                data: self.shown(r).iter().map(|d| String::from_utf8_lossy(d).into_owned()).collect(),
            })
            .collect()
    }

    // ---- changing ----

    /// Applies one edit. Every line number refers to the zone before it.
    pub fn edit(&self, add: &[Input], edit: &[Input], remove: &[u32], today: u32) -> Result<Self> {
        if add.is_empty() && edit.is_empty() && remove.is_empty() {
            return Err("There is nothing to change.".into());
        }
        let at = |line: u32| {
            let found = self.records().find(|(e, _)| e.lines.start == line as usize);
            found.ok_or_else(|| format!("No record starts at line index {line}."))
        };
        // The new text of each changed span.
        let mut changes: BTreeMap<usize, (Range<usize>, String)> = BTreeMap::new();
        let mut change = |e: &Entry, text: String| match changes.insert(e.span.start, (e.span.clone(), text)) {
            Some(_) => Err(format!("Line index {} is named twice.", e.lines.start)),
            None => Ok(()),
        };
        for line in remove {
            let (entry, record) = at(*line)?;
            if record.rtype == "SOA" {
                return Err("The SOA record cannot be removed.".into());
            }
            change(entry, String::new())?;
        }
        for record in edit {
            let (entry, old) = at(record.line_index.ok_or("An edited record needs a line index.")?)?;
            let ready = Ready::new(record, &self.name)?;
            if (ready.rtype == "SOA") != (old.rtype == "SOA") {
                return Err("The SOA record cannot be replaced by another type, nor another record by it.".into());
            }
            if ready.rtype == "SOA" && ready.data[2] != self.serial().to_string() {
                return Err("The server sets the serial number itself. Send the current one.".into());
            }
            change(entry, ready.write(entry.lines.len()))?;
        }
        let mut text = self.text.clone();
        for (span, new) in changes.into_values().rev() {
            text.replace_range(span, &new);
        }
        if !text.ends_with('\n') {
            text.push('\n');
        }
        for record in add {
            if record.line_index.is_some() {
                return Err("A new record cannot have a line index.".into());
            }
            text += &Ready::new(record, &self.name)?.write(1);
        }
        Self::parse(&self.name, &text)?.with_new_serial(self.serial(), today)
    }

    /// Every record with this time to live, and nothing else changed.
    pub fn with_ttl(&self, ttl: u32, today: u32) -> Result<Self> {
        if !(1..=i32::MAX as u32).contains(&ttl) {
            return Err("The time to live must be a number of seconds from 1 to 2147483647.".into());
        }
        let mut text = self.text.clone();
        for e in self.entries.iter().rev() {
            let new = match &e.item {
                Item::Record(r) => {
                    let data = r.data.iter().map(|t| self.text[t.span.clone()].to_owned()).collect();
                    Ready { name: r.name.clone(), ttl, rtype: r.rtype.clone(), data }.write(e.lines.len())
                }
                Item::Control => format!("$TTL {ttl}\n"),
                Item::Blank | Item::Comment => continue,
            };
            text.replace_range(e.span.clone(), &new);
        }
        Self::parse(&self.name, &text)?.with_new_serial(self.serial(), today)
    }

    /// Replaces the serial number only, so that the rest of the text stays as it is.
    fn with_new_serial(mut self, old: u32, today: u32) -> Result<Self> {
        let serial = next_serial(old, today)?;
        let (_, span) = self.soa_serial()?;
        self.text.replace_range(span, &serial.to_string());
        Self::parse(&self.name, &self.text)
    }

    /// The same records with a serial number that is higher than any that a
    /// signed copy of this zone was served with: signing adds up to 2.
    pub fn touched(&self, today: u32) -> Result<Self> {
        self.clone().with_new_serial(self.serial().saturating_add(2), today)
    }

    /// The zone for another domain: its name changes wherever it stands as a whole, also inside texts and comments.
    pub fn renamed(&self, name: &str, today: u32) -> Result<Self> {
        let text = replace_name(&self.text, &self.name, name);
        Self::parse(name, &text)?.with_new_serial(self.serial().saturating_add(2), today)
    }

    /// The default zone again, with a higher serial number and the old TXT records.
    pub fn reset(&self, defaults: &Defaults, today: u32) -> Result<Self> {
        let texts = || self.records().filter(|(_, r)| r.rtype == "TXT").map(|(_, r)| r);
        let mut text = defaults.text(&self.name, 0, &texts().map(|r| r.name.as_str()).collect())?;
        for r in texts() {
            let data: Vec<_> = r.data.iter().map(|t| quoted(&t.text)).collect();
            text += &format!("{}.\t{}\tIN\tTXT\t{}\n", r.name, r.ttl, data.join(" "));
        }
        Self::parse(&self.name, &text)?.with_new_serial(self.serial(), today)
    }

    pub fn new(name: &str, defaults: &Defaults, today: u32) -> Result<Self> {
        Self::parse(name, &defaults.text(name, next_serial(0, today)?, &BTreeSet::new())?)
    }

    /// The first address of a name, if the zone has one.
    pub fn address(&self, name: &str) -> Option<String> {
        let (_, r) = self.records().find(|(_, r)| r.name == name && r.rtype == "A")?;
        String::from_utf8(r.data.first()?.text.clone()).ok()
    }
}

/// `today` is YYYYMMDD. After 100 changes in a day the number simply goes on, so it always grows.
fn next_serial(old: u32, today: u32) -> Result<u32> {
    let next = old.checked_add(1).ok_or("The zone's serial number has reached its maximum.")?;
    Ok(next.max(today * 100))
}

// ---- checking and writing one record ----

fn labels(name: &str, wildcard: bool) -> bool {
    name.len() <= 253
        && name.split('.').enumerate().all(|(i, l)| {
            (1..=63).contains(&l.len())
                && (l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
                    || wildcard && i == 0 && l == "*")
        })
}

/// Completes a record's name and returns it without the final period. A name
/// that already ends in the zone's name is taken as complete, because the
/// documentation's examples leave the period out.
fn owner_name(text: &str, zone: &str) -> Result<String> {
    let name = text.to_ascii_lowercase();
    let inside = |n: &str| n == zone || n.strip_suffix(zone).is_some_and(|p| p.ends_with('.'));
    let full = match name.strip_suffix('.') {
        _ if name == "@" => zone.to_owned(),
        Some(full) => full.to_owned(),
        None if inside(&name) => name,
        None => format!("{name}.{zone}"),
    };
    if !labels(&full, true) {
        return Err(format!("“{}” is not a valid record name.", text.escape_debug()));
    }
    if !inside(&full) {
        return Err(format!("“{full}” is not part of the zone “{zone}”."));
    }
    Ok(full)
}

/// Completes a host name inside a record. A name with a period in it is taken as
/// complete even without the final one: undocumented, but all examples look like
/// that. A single word belongs to the zone.
fn host_name(text: &str, zone: &str) -> Result<String> {
    let name = text.to_ascii_lowercase();
    let full = match name.strip_suffix('.') {
        _ if name == "@" => zone.to_owned(),
        Some(full) => full.to_owned(),
        None if name.contains('.') => name,
        None => format!("{name}.{zone}"),
    };
    // Otherwise a mistyped address would become a name.
    if !labels(&full, false) || full.parse::<Ipv4Addr>().is_ok() {
        return Err(format!("“{}” is not a valid host name.", text.escape_debug()));
    }
    Ok(full + ".")
}

/// Replaces a domain, and the end of longer names, but not a part of another domain.
fn replace_name(text: &str, old: &str, new: &str) -> String {
    let lower = text.to_ascii_lowercase();
    let part = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let (mut out, mut from) = (String::with_capacity(text.len()), 0);
    for (at, _) in lower.match_indices(old) {
        let after = &lower.as_bytes()[at + old.len()..];
        let goes_on = after.first().is_some_and(|b| part(b) || *b == b'.' && after.get(1).is_some_and(part));
        if !goes_on && !lower.as_bytes()[..at].last().is_some_and(part) {
            out += &text[from..at];
            out += new;
            from = at + old.len();
        }
    }
    out + &text[from..]
}

fn quoted(bytes: &[u8]) -> String {
    let mut out = String::from("\"");
    for b in bytes {
        match b {
            b'"' | b'\\' => out.extend(['\\', *b as char]),
            0x20..0x7f => out.push(*b as char),
            _ => out += &format!("\\{b:03}"),
        }
    }
    out + "\""
}

/// A checked record, written in our own form.
struct Ready {
    name: String,
    ttl: u32,
    rtype: String,
    data: Vec<String>,
}

impl Ready {
    fn new(input: &Input, zone: &str) -> Result<Self> {
        let rtype = input.record_type.to_ascii_uppercase();
        if !TYPES.contains(&rtype.as_str()) {
            return Err(format!("Records of the type “{}” are not supported.", input.record_type.escape_debug()));
        }
        if input.ttl > i32::MAX as u32 {
            return Err("The TTL is too large.".into());
        }
        let name = owner_name(&input.dname, zone)?;
        let given: Vec<&str> = input.data.iter().map(String::as_str).collect();
        let host = |t| host_name(t, zone);
        // RFC 7505 and RFC 2782: a single period means that there is no such service.
        let host_or_none = |t| if t == "." { Ok(".".into()) } else { host(t) };
        let data = match (rtype.as_str(), given.as_slice()) {
            ("A", [ip]) => vec![ip.parse::<Ipv4Addr>().map_err(|_| "The IPv4 address is not valid.")?.to_string()],
            ("AAAA", [ip]) => vec![ip.parse::<Ipv6Addr>().map_err(|_| "The IPv6 address is not valid.")?.to_string()],
            ("CNAME" | "NS" | "PTR", [target]) => vec![host(target)?],
            ("MX", [preference, exchange]) => vec![int::<u16>(preference)?, host_or_none(exchange)?],
            ("SRV", [priority, weight, port, target]) => {
                vec![int::<u16>(priority)?, int::<u16>(weight)?, int::<u16>(port)?, host_or_none(target)?]
            }
            ("CAA", [flag, tag, value]) => {
                if tag.is_empty() || tag.len() > 15 || !tag.bytes().all(|c| c.is_ascii_alphanumeric()) {
                    return Err("The CAA tag is not valid.".into());
                }
                if value.len() > 1000 || !value.bytes().all(|c| matches!(c, 0x20..0x7f) && c != b'"' && c != b'\\') {
                    return Err("The CAA value is not valid.".into());
                }
                vec![int::<u8>(flag)?, tag.to_ascii_lowercase(), quoted(value.as_bytes())]
            }
            ("DS", [key, algorithm, kind, digest]) => {
                let kind = int::<u8>(kind)?;
                let length = match kind.as_str() {
                    "1" => 40,
                    "2" => 64,
                    "4" => 96,
                    _ => return Err("The DS digest type must be 1, 2 or 4.".into()),
                };
                if digest.len() != length || !digest.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err("The DS digest does not fit its type.".into());
                }
                vec![int::<u16>(key)?, int::<u8>(algorithm)?, kind, digest.to_ascii_lowercase()]
            }
            ("SOA", [mname, rname, numbers @ ..]) if numbers.len() == 5 => {
                if name != zone {
                    return Err("The SOA record belongs to the domain itself.".into());
                }
                let mut data = vec![host(mname)?, host(&rname.replacen('@', ".", 1))?];
                for n in numbers {
                    data.push(int::<u32>(n)?);
                }
                data
            }
            ("TXT", [_, ..]) => {
                if given.iter().map(|t| t.len()).sum::<usize>() > MAX_TXT {
                    return Err("The TXT record is too long.".into());
                }
                // One string holds 255 bytes. Readers join the strings again.
                let parts = given.iter().flat_map(|t| match t.as_bytes() {
                    b"" => vec![quoted(b"")],
                    b => b.chunks(255).map(quoted).collect(),
                });
                parts.collect()
            }
            _ => return Err(format!("The number of values does not fit a {rtype} record.")),
        };
        Ok(Self { name, ttl: input.ttl, rtype, data })
    }

    /// Writes the record on exactly this many lines, joined by parentheses.
    fn write(&self, lines: usize) -> String {
        let mut out = format!("{}.\t{}\tIN\t{}", self.name, self.ttl, self.rtype);
        if lines <= 1 {
            return format!("{out}\t{}\n", self.data.join(" "));
        }
        let (first, rest) = self.data.split_at(self.data.len().saturating_sub(lines - 1));
        for d in first {
            out += &format!(" {d}");
        }
        out += " (";
        for i in 0..lines - 1 {
            out += &format!("\n\t{}", rest.get(i).map_or("", String::as_str));
        }
        out + " )\n"
    }
}

/// Reads a number and writes it again, so that nothing else can come along.
fn int<T: std::str::FromStr + ToString>(text: &str) -> Result<String> {
    let n: Option<T> = text.bytes().all(|c| c.is_ascii_digit()).then(|| text.parse().ok()).flatten();
    n.map(|n| n.to_string()).ok_or_else(|| format!("“{}” is not a valid number here.", text.escape_debug()))
}

pub(crate) fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { LETTERS[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TODAY: u32 = 20261223;

    #[test]
    fn a_time_to_live_for_every_record() {
        let text = "$TTL 60\n; note\na.example. IN SOA ns1.x. root.x. (\n 5 ; serial\n 1 2 3 4)\na.example. 9 IN NS ns1.x.\nt IN TXT \"a b\" \"\\\"c;\"\n";
        let new = Zone::parse("a.example", text).unwrap().with_ttl(300, TODAY).unwrap();
        assert!(new.stored().iter().all(|r| r.ttl == 300));
        assert!(new.text().starts_with("$TTL 300\n; note\n"), "{}", new.text());
        assert_eq!(new.serial(), TODAY * 100);
        let old = Zone::parse("a.example", text).unwrap();
        let data =
            |z: &Zone| z.stored().into_iter().map(|r| (r.name, r.line_index, r.data)).skip(1).collect::<Vec<_>>();
        assert_eq!(data(&old), data(&new));
    }

    fn text(template: &str) -> String {
        template::BUILT_IN.iter().find(|(n, _)| *n == template).unwrap().1.into()
    }

    fn defaults() -> Defaults {
        Defaults {
            ip: Ipv4Addr::new(192, 0, 2, 1),
            ipv6: None,
            template: text("standard"),
            shared_ip: Ipv4Addr::new(192, 0, 2, 9),
            addresses: vec![],
            nameservers: vec!["ns1.host.example".into(), "ns2.host.example".into()],
        }
    }

    fn zone() -> Zone {
        Zone::new("a.example", &defaults(), TODAY).unwrap()
    }

    fn rec(name: &str, rtype: &str, data: &[&str]) -> Input {
        Input {
            line_index: None,
            dname: name.into(),
            ttl: 300,
            record_type: rtype.into(),
            data: data.iter().map(|d| d.to_string()).collect(),
        }
    }

    fn at(line: u32, r: Input) -> Input {
        Input { line_index: Some(line), ..r }
    }

    fn add(r: Input) -> Result<Zone> {
        zone().edit(&[r], &[], &[], TODAY)
    }

    fn find<'a>(z: &'a [StoredRecord], name: &str, rtype: &str) -> &'a StoredRecord {
        z.iter().find(|r| r.name == name && r.record_type == rtype).unwrap()
    }

    #[test]
    fn default_zone() {
        let z = zone();
        assert_eq!(z.serial(), 2026122300);
        let all = z.stored();
        let soa = &all[0];
        assert_eq!((soa.line_index, soa.lines, soa.data[0].as_str()), (2, 6, "ns1.host.example."));
        assert_eq!(all.iter().filter(|r| r.record_type == "NS").count(), 2);
        assert_eq!(find(&all, "www.a.example.", "CNAME").data, ["a.example."]);
        assert_eq!(find(&all, "whm.a.example.", "A").data, ["192.0.2.1"]);

        let simple = Defaults { template: text("simple"), nameservers: vec![], ..defaults() };
        let types: Vec<_> =
            Zone::new("a.example", &simple, TODAY).unwrap().stored().into_iter().map(|r| r.record_type).collect();
        assert_eq!(types, ["SOA", "NS", "A"]);
    }

    #[test]
    fn name_servers_inside_the_zone_get_an_address() {
        for (ns, ip) in [("ns1.a.example", "192.0.2.9"), ("www.a.example", "192.0.2.1"), ("a.example", "192.0.2.1")] {
            for (template, _) in template::BUILT_IN {
                let d = Defaults { nameservers: vec![ns.into()], template: text(template), ..defaults() };
                let z = Zone::new("a.example", &d, TODAY).unwrap();
                let ip = if ns == "www.a.example" && *template == "simple" { "192.0.2.9" } else { ip };
                assert_eq!(z.address(ns).as_deref(), Some(ip), "{ns} {template:?}");
            }
        }
    }

    #[test]
    fn serial_numbers_only_grow() {
        assert_eq!(next_serial(2026122205, TODAY).unwrap(), 2026122300);
        assert_eq!(next_serial(2026122300, TODAY).unwrap(), 2026122301);
        assert_eq!(next_serial(2026122399, TODAY).unwrap(), 2026122400);
        assert_eq!(next_serial(2030010100, TODAY).unwrap(), 2030010101);
        assert!(next_serial(u32::MAX, TODAY).is_err());
    }

    const FOREIGN: &str = "; a comment ( with \"signs\n\n$TTL 1h\n";

    /// A layout that we would not write ourselves.
    const LOOSE: &str = "; a comment ( with \"signs
$TTL 600

@ IN SOA ns1 admin.other.example. ( 2020010100 ; the serial (
  3600 1800 ; more

  1209600 86400 )
a.example. 60 IN NS ns1 ; trailing
ns1 IN 60 A 192.0.2.5
long 60 TXT (\"one; two\" ; inside
   \"a\\\"b\\\\\\195\\169\"
 )
odd 60 IN TYPE999 \\# 2 abcd
last IN MX 5 mail.other.example.";

    #[test]
    fn reads_loose_text_and_keeps_every_other_line() {
        assert!(Zone::parse("a.example", FOREIGN).is_err());
        let z = Zone::parse("a.example", LOOSE).unwrap();
        let all = z.stored();
        let places: Vec<_> = all.iter().map(|r| (r.line_index, r.lines)).collect();
        assert_eq!(places, [(3, 4), (7, 1), (8, 1), (9, 3), (12, 1), (13, 1)]);
        assert_eq!(all[3].data, ["one; two", "a\"b\\é"]);
        assert_eq!(all[2].ttl, 60);
        assert_eq!(all[0].ttl, 600);
        assert_eq!(all[1].data, ["ns1.a.example."]);

        // Three lines stay three lines, and only the serial changes elsewhere.
        let new = z.edit(&[], &[at(9, rec("long", "A", &["192.0.2.7"]))], &[8], TODAY).unwrap();
        let (old_lines, new_lines): (Vec<_>, Vec<_>) = (LOOSE.lines().collect(), new.text().lines().collect());
        assert_eq!(new_lines.len(), old_lines.len() - 1);
        for (i, line) in old_lines.iter().enumerate().filter(|(i, _)| ![8, 9, 10, 11].contains(i)) {
            let moved = if i > 8 { i - 1 } else { i };
            assert_eq!(new_lines[moved], line.replace("2020010100", "2026122300"));
        }
        let all = new.stored();
        let a = find(&all, "long.a.example.", "A");
        assert_eq!((a.line_index, a.lines, a.data[0].as_str()), (8, 3, "192.0.2.7"));
    }

    #[test]
    fn edited_records_keep_their_number_of_lines() {
        let soa = rec("@", "SOA", &["ns9.host.example", "me@a.example", "2026122300", "1", "2", "3", "4"]);
        for lines in 1..12 {
            let mut z = zone().text().replacen("NS\tns1.host.example.", "NS\t(ns1.host.example.", 1);
            z = z.replacen("(ns1.host.example.", &format!("(ns1.host.example.{})", "\n".repeat(lines - 1)), 1);
            let z = Zone::parse("a.example", &z).unwrap();
            let before = z.stored();
            assert_eq!(before[1].lines as usize, lines);
            let ns = at(8, rec("a.example.", "NS", &["ns3.host.example."]));
            let after = z.edit(&[], &[at(2, soa.clone()), ns], &[], TODAY).unwrap().stored();
            let places = |all: &[StoredRecord]| all.iter().map(|r| (r.line_index, r.lines)).collect::<Vec<_>>();
            assert_eq!(places(&before), places(&after));
            assert_eq!(after[0].data[..4], ["ns9.host.example.", "me.a.example.", "2026122301", "1"]);
            assert_eq!(after[1].data, ["ns3.host.example."]);
        }
    }

    #[test]
    fn every_type_reads_back_as_written() {
        let digest = "ab".repeat(32);
        let hosts = "ab".repeat(20);
        for (rtype, data, shown) in [
            ("a", vec!["192.0.2.8"], vec!["192.0.2.8"]),
            ("AAAA", vec!["2001:0db8:0:0:1:0:0:1"], vec!["2001:db8::1:0:0:1"]),
            ("CNAME", vec!["Other.Example"], vec!["other.example."]),
            ("CNAME", vec!["www"], vec!["www.a.example."]),
            ("MX", vec!["010", "mail.other.example."], vec!["10", "mail.other.example."]),
            ("MX", vec!["0", "."], vec!["0", "."]),
            ("NS", vec!["ns1.other.example"], vec!["ns1.other.example."]),
            ("SRV", vec!["0", "2", "389", "s.other.example"], vec!["0", "2", "389", "s.other.example."]),
            ("CAA", vec!["0", "issue", "ca.example; x=y"], vec!["0", "issue", "ca.example; x=y"]),
            ("CAA", vec!["128", "iodef", "mailto:a@b.example"], vec!["128", "iodef", "mailto:a@b.example"]),
            ("PTR", vec!["host.other.example."], vec!["host.other.example."]),
            ("DS", vec!["2642", "8", "2", &digest], vec!["2642", "8", "2", &digest]),
            ("DS", vec!["2642", "8", "1", &hosts], vec!["2642", "8", "1", &hosts]),
            ("TXT", vec!["", "a b"], vec!["", "a b"]),
        ] {
            let z = add(rec("new", rtype, &data)).unwrap();
            let all = z.stored();
            assert_eq!(all.last().unwrap().data, shown, "{rtype}");
            assert_eq!(all.len(), zone().stored().len() + 1);
        }
    }

    #[test]
    fn long_texts_are_split_and_joined() {
        let long = "k=\"é\\;(".repeat(100);
        let z = add(rec("dkim._domainkey", "TXT", &[&long])).unwrap();
        let line = z.lines().pop().unwrap();
        let LineKind::Record { data_b64, .. } = line.kind else { panic!() };
        assert_eq!(data_b64.len(), long.len().div_ceil(255));
        let text = z.text().lines().last().unwrap();
        assert!(text.is_ascii());
        let last = z.records().last().unwrap().1;
        let joined: Vec<u8> = last.data.iter().flat_map(|t| t.text.clone()).collect();
        assert_eq!(joined, long.as_bytes());
        assert!(last.data.iter().all(|t| t.text.len() <= 255));
        assert!(add(rec("x", "TXT", &["x".repeat(MAX_TXT + 1).as_str()])).is_err());
    }

    /// Puts hostile text into every field of every type. A field is either
    /// refused, or it stays inside its own record.
    #[test]
    fn nothing_escapes_from_its_field() {
        let hostile = [
            "x\n$INCLUDE /etc/shadow",
            "x\r\n$GENERATE 1-9 a$ A 192.0.2.66",
            "$INCLUDE /etc/shadow",
            "$ORIGIN evil.example.",
            "x\nevil 60 IN A 192.0.2.66",
            "x\" \nevil 60 IN A 192.0.2.66\n\"",
            "x\\\" ) ; \nevil 60 IN A 192.0.2.66",
            "x\\",
            "\\010evil",
            "x ) evil 60 IN A 192.0.2.66 (",
            "1 60 IN A 192.0.2.66",
            "x;comment",
            "x\0y",
            "x\u{2028}y",
            "x\ty",
            "",
        ];
        let digest = "ab".repeat(20);
        let valid = [
            ("A", vec!["192.0.2.8"]),
            ("AAAA", vec!["::1"]),
            ("CNAME", vec!["o.example."]),
            ("MX", vec!["1", "o.example."]),
            ("NS", vec!["o.example."]),
            ("SRV", vec!["0", "2", "389", "o.example."]),
            ("CAA", vec!["0", "issue", "ca.example"]),
            ("PTR", vec!["o.example."]),
            ("DS", vec!["1", "8", "1", &digest]),
            ("TXT", vec!["one", "two"]),
        ];
        let base = zone();
        for bad in hostile {
            for (rtype, data) in &valid {
                assert!(add(rec(bad, rtype, data)).is_err(), "name {bad:?}");
                assert!(add(rec("new", bad, data)).is_err(), "type {bad:?}");
                for i in 0..data.len() {
                    let mut data = data.clone();
                    data[i] = bad;
                    for lines in [1, 3] {
                        let start = format!("new.a.example. 60 IN A ({}192.0.2.1)\n", "\n".repeat(lines - 1));
                        let z = Zone::parse("a.example", &(base.text().to_owned() + &start)).unwrap();
                        let line = z.stored().last().unwrap().line_index;
                        match z.edit(&[], &[at(line, rec("new", rtype, &data))], &[], TODAY) {
                            Err(_) => assert_ne!(*rtype, "TXT", "{bad:?} is fine in a TXT record"),
                            Ok(new) => {
                                let (before, after) = (base.stored(), new.stored());
                                assert_eq!(after.len(), before.len() + 1, "{rtype} {i} {bad:?}");
                                assert_eq!(after.last().unwrap().name, "new.a.example.");
                                assert_eq!(after[1..before.len()], before[1..]);
                                assert_eq!(after.last().unwrap().lines as usize, lines);
                                let kinds = |z: &Zone| {
                                    z.lines().iter().filter(|l| !matches!(l.kind, LineKind::Record { .. })).count()
                                };
                                assert_eq!(kinds(&new), kinds(&base));
                                assert!(["TXT", "CAA"].contains(rtype), "{rtype} {i} {bad:?}");
                            }
                        }
                    }
                }
            }
            for i in 0..7 {
                let mut soa = vec!["ns.o.example", "me.o.example", "2026122300", "1", "2", "3", "4"];
                soa[i] = bad;
                assert!(base.edit(&[], &[at(2, rec("@", "SOA", &soa))], &[], TODAY).is_err(), "SOA {i} {bad:?}");
            }
        }
    }

    #[test]
    fn wrong_records_are_refused() {
        for (name, rtype, data) in [
            ("b.example.", "A", vec!["192.0.2.1"]),
            ("xa.example.", "A", vec!["192.0.2.1"]),
            ("x..y", "A", vec!["192.0.2.1"]),
            ("x.*", "A", vec!["192.0.2.1"]),
            ("x", "A", vec!["192.0.2.256"]),
            ("x", "A", vec!["192.0.2.1", "192.0.2.2"]),
            ("x", "A", vec![]),
            ("x", "AAAA", vec!["192.0.2.1"]),
            ("x", "CNAME", vec!["192.0.2.1"]),
            ("x", "CNAME", vec!["."]),
            ("x", "MX", vec!["65536", "m.example"]),
            ("x", "MX", vec!["+1", "m.example"]),
            ("x", "DS", vec!["1", "8", "2", "abcd"]),
            ("x", "DS", vec!["1", "8", "9", "abcd"]),
            ("x", "SOA", vec!["a.example", "b.example", "1", "2", "3", "4", "5"]),
            ("x", "LUA", vec!["A", "os.execute('id')"]),
            ("x", "ALIAS", vec!["o.example"]),
            ("www", "TXT", vec!["next to a CNAME"]),
            ("@", "CNAME", vec!["o.example"]),
            ("@", "A", vec!["192.0.2.1"]),
        ] {
            assert!(add(rec(name, rtype, &data)).is_err(), "{name} {rtype} {data:?}");
        }
        assert!(add(rec("*", "A", &["192.0.2.1"])).is_ok());
        assert!(add(Input { ttl: u32::MAX, ..rec("x", "A", &["192.0.2.1"]) }).is_err());
    }

    #[test]
    fn a_zone_keeps_its_foundation() {
        let z = zone();
        let edit = |edit: &[Input], remove: &[u32]| z.edit(&[], edit, remove, TODAY);
        assert!(edit(&[], &[]).is_err());
        assert!(edit(&[], &[2]).is_err(), "the SOA record");
        assert!(edit(&[], &[8]).is_ok(), "one of two NS records");
        assert!(edit(&[], &[8, 9]).is_err(), "all NS records");
        for no_record in [0, 1, 3, 7, 999] {
            assert!(edit(&[], &[no_record]).is_err(), "{no_record}");
        }
        assert!(edit(&[], &[10, 10]).is_err());
        assert!(edit(&[at(10, rec("x", "A", &["192.0.2.1"]))], &[10]).is_err());
        assert!(edit(&[at(2, rec("@", "A", &["192.0.2.8"]))], &[]).is_err());
        let soa = |serial| at(2, rec("@", "SOA", &["n.example", "h.example", serial, "1", "2", "3", "4"]));
        assert!(edit(&[soa("4294967295")], &[]).is_err());
        assert!(edit(&[soa("2026122300")], &[]).is_ok());
    }

    #[test]
    fn a_reset_keeps_only_texts() {
        let binary = zone().text().to_owned() + "bin 60 IN TXT \"\\000\\255\\\"\" two\n";
        let z = Zone::parse("a.example", &binary).unwrap();
        let www = z.stored().iter().find(|r| r.name == "www.a.example.").unwrap().line_index;
        let changes = [rec("x", "A", &["192.0.2.3"]), rec("www", "TXT", &["v=1"])];
        let z = z.edit(&changes, &[], &[www], TODAY).unwrap();
        let new = z.reset(&defaults(), TODAY).unwrap();
        assert_eq!(new.serial(), 2026122302);
        assert_eq!(new.records().filter(|(_, r)| r.rtype == "TXT").count(), 2);
        assert!(new.text().contains("bin.a.example.\t60\tIN\tTXT\t\"\\000\\255\\\"\" \"two\""));
        assert_eq!(new.address("www.a.example").as_deref(), Some("192.0.2.1"));
        assert_eq!(new.address("x.a.example"), None);
    }

    #[test]
    fn base64_matches_the_rfc() {
        for (plain, coded) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg==")] {
            assert_eq!(base64(plain.as_bytes()), coded);
        }
        assert_eq!(base64(&[255, 254, 253]), "//79");
    }
}
