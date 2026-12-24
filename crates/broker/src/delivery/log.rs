//! Reads Exim's log.
//!
//! Strangers choose much of what is in a line: names of servers, senders,
//! message ids and what other servers say. So a line is read from its start,
//! one part after the other, and nothing is searched for in what they wrote.

use panelkeel_proto::delivery::Kind;
use std::collections::{HashMap, HashSet};
use std::io::{self, BufRead, Read};

/// Longer lines do not exist. The rest of one would be skipped.
const LONGEST: u64 = 1 << 20;

/// A message that the server accepted.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Message {
    pub id: String,
    pub sent: i64,
    pub sender: String,
    pub host: String,
    pub ip: String,
    /// How the sender signed in, and as whom.
    pub auth: String,
    pub login: String,
    /// The system user whose program sent it.
    pub program: String,
    pub size: u64,
    pub recipients: Vec<String>,
    pub spam: Option<i64>,
    /// Whether the reader of this log has counted it already.
    pub counted: bool,
    tried: HashSet<String>,
}

impl Message {
    /// Recipients for whom nothing has happened yet.
    fn waiting(&self) -> impl Iterator<Item = &String> {
        self.recipients.iter().filter(|r| !self.tried.contains(&r.to_ascii_lowercase()))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Attempt {
    pub kind: Kind,
    pub time: i64,
    pub recipient: String,
    /// The last address, or a program or file.
    pub delivered_to: String,
    pub router: String,
    pub transport: String,
    pub host: String,
    pub ip: String,
    pub message: String,
}

/// What happened, in the order of the log.
#[derive(Debug)]
pub enum Event<'a> {
    Arrived(&'a mut Message),
    Tried(&'a mut Message, Attempt),
    /// Not accepted from the sender. The message has no recipients of its own.
    Refused(&'a Message, Attempt),
    /// The server is finished with it, after so many seconds.
    Done(&'a Message, u64),
    /// At the end of the log: nothing has happened to this recipient yet.
    Waiting(&'a Message, &'a str),
}

/// `text` up to the first `end` outside double quotes, and what follows it.
fn unquoted<'a>(text: &'a str, end: &str) -> Option<(&'a str, &'a str)> {
    let (mut inside, mut escaped) = (false, false);
    for (at, c) in text.char_indices() {
        if !inside && text[at..].starts_with(end) {
            return Some((&text[..at], &text[at + end.len()..]));
        }
        match c {
            _ if escaped => escaped = false,
            '\\' if inside => escaped = true,
            '"' => inside = !inside,
            _ => {}
        }
    }
    None
}

fn plain(address: &str) -> String {
    if address == "<>" { String::new() } else { address.to_owned() }
}

/// `2026-12-23 23:08:55 +0200 ` at the start of a line.
fn time(line: &str) -> Option<(i64, &str)> {
    let (text, rest) = (line.get(..19)?, line.get(20..)?);
    let naive = chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M:%S").ok()?;
    if let Some(zone) =
        rest.get(..5).filter(|z| z.starts_with(['+', '-']) && z[1..].bytes().all(|b| b.is_ascii_digit()))
    {
        let minutes = zone[1..3].parse::<i64>().ok()? * 60 + zone[3..].parse::<i64>().ok()?;
        let seconds = if zone.starts_with('-') { -minutes * 60 } else { minutes * 60 };
        return Some((naive.and_utc().timestamp() - seconds, rest.get(6..)?));
    }
    // From before the panel's own configuration.
    let local = naive.and_local_timezone(chrono::Local).earliest()?;
    Some((local.timestamp(), rest))
}

/// `1xgVS3-000000001hj-33W1 ` at the start of a text. Older versions have shorter ones.
fn id(text: &str) -> Option<(&str, &str)> {
    let (id, rest) = text.split_once(' ')?;
    let parts: Vec<_> = id.split('-').collect();
    let right = matches!(parts.iter().map(|p| p.len()).collect::<Vec<_>>()[..], [6, 6 | 11, 2 | 4])
        && parts.iter().all(|p| p.bytes().all(|b| b.is_ascii_alphanumeric()));
    right.then_some((id, rest))
}

/// `[192.0.2.1]:25:` without what is around the address.
fn ip(word: &str) -> Option<&str> {
    word.strip_prefix('[')?.split_once(']').map(|(ip, _)| ip)
}

/// `1d2h3m4s`
fn seconds(text: &str) -> u64 {
    let (mut all, mut number) = (0, 0);
    for c in text.chars() {
        match (c, c.to_digit(10)) {
            (_, Some(d)) => number = number * 10 + u64::from(d),
            ('w', _) => all += std::mem::take(&mut number) * 7 * 86400,
            ('d', _) => all += std::mem::take(&mut number) * 86400,
            ('h', _) => all += std::mem::take(&mut number) * 3600,
            ('m', _) => all += std::mem::take(&mut number) * 60,
            ('s', _) => all += std::mem::take(&mut number),
            _ => return all,
        }
    }
    all
}

/// The parts about the sender: `H=name [ip] P=… A=… S=…`, up to one that a stranger filled.
fn about_sender(m: &mut Message, text: &str) {
    for word in text.split(' ') {
        match word.split_once('=') {
            Some(("H", name)) => m.host = name.trim_matches(['(', ')']).to_owned(),
            Some(("U", user)) => m.program = user.to_owned(),
            Some(("A", value)) => {
                let (method, login) = value.split_once(':').unwrap_or((value, ""));
                (m.auth, m.login) = (method.to_owned(), login.to_owned());
            }
            Some(("S", size)) => m.size = size.parse().unwrap_or(0),
            Some(("id" | "T", _)) => break,
            None if m.ip.is_empty() => m.ip = ip(word).unwrap_or_default().to_owned(),
            _ => {}
        }
    }
    // With a name server's answer in front, the name that the sender claims is in brackets behind it.
    if m.host.starts_with('[') {
        m.host.clear();
    }
}

fn arrival(id: &str, sent: i64, text: &str) -> Option<Message> {
    let (sender, rest) = unquoted(text, " ")?;
    let mut m = Message { id: id.into(), sent, sender: plain(sender), ..Message::default() };
    // The recipients are the end of the line, so the last “for” is the real one, unless it is in quotes.
    let outside =
        |(at, _): &(usize, &str)| rest[*at..].replace("\\\\", "").replace("\\\"", "").matches('"').count() % 2 == 0;
    let (about, mut to) =
        rest.rmatch_indices(" for ").find(outside).map_or((rest, ""), |(at, f)| (&rest[..at], &rest[at + f.len()..]));
    about_sender(&mut m, about);
    while !to.is_empty() {
        let (one, more) = unquoted(to, " ").unwrap_or((to, ""));
        m.recipients.push(one.to_owned());
        to = more;
    }
    // Without “P=local” in front, U= is only what the other server says about its user.
    if !m.ip.is_empty() {
        m.program.clear();
    }
    Some(m)
}

/// Where the address of an attempt ends: before the router, or before the reason if there was none.
fn address_end(text: &str) -> Option<usize> {
    // A program, a file or a word like `:blackhole:` can have signs of its own.
    if text.starts_with(['|', '/', ':']) {
        return text.find(" R=");
    }
    let ends = [" R=", ": ", " routing defer", " defer ("];
    ends.iter().filter_map(|e| unquoted(text, e)).map(|(address, _)| address.len()).min()
}

/// `address <original> R=router T=transport H=host [ip]: what happened`
fn attempt(kind: Kind, time: i64, text: &str) -> Option<Attempt> {
    let (who, mut rest) = text.split_at(address_end(text)?);
    // The original recipient is there only if it differs.
    let (last, recipient) = match who.strip_suffix('>').and_then(|w| w.rsplit_once(" <")) {
        // Between them can be the address that had the program or file.
        Some((last, original)) => (last.rsplit_once(" (").map_or(last, |(l, _)| l), original),
        None => (who, who),
    };
    let mut a = Attempt { recipient: recipient.into(), delivered_to: last.into(), ..Attempt::empty(kind, time) };
    loop {
        rest = rest.trim_start();
        if let Some(said) = rest.strip_prefix("C=\"") {
            a.message = said.rsplit_once('"').map_or(said, |(said, _)| said).to_owned();
            break;
        }
        let (word, more) = rest.split_once(' ').unwrap_or((rest, ""));
        let (word, last) = word.strip_suffix(':').map_or((word, false), |w| (w, true));
        match word.split_once('=') {
            Some(("R", v)) => a.router = v.into(),
            Some(("T", v)) => a.transport = v.into(),
            Some(("H", v)) => a.host = v.into(),
            _ => a.ip = ip(word).map_or(std::mem::take(&mut a.ip), Into::into),
        }
        rest = more;
        if last || rest.is_empty() {
            a.message = rest.trim().to_owned();
            break;
        }
    }
    // Dovecot tells the complete address of the mailbox. Exim logs only the first half.
    if a.transport == "mailbox"
        && let Some((address, _)) = a.message.split_once('<').and_then(|(_, r)| r.split_once('>'))
    {
        a.delivered_to = address.to_owned();
    }
    Some(a)
}

impl Attempt {
    pub fn empty(kind: Kind, time: i64) -> Self {
        let none = String::new;
        Self {
            kind,
            time,
            recipient: none(),
            delivered_to: none(),
            router: none(),
            transport: none(),
            host: none(),
            ip: none(),
            message: none(),
        }
    }
}

/// `H=name [ip] F=<sender> A=method:login rejected RCPT <address>: reason`
fn refusal(time: i64, text: &str) -> Option<(Message, Attempt)> {
    if !text.starts_with("H=") && !text.starts_with("U=") {
        return None;
    }
    let mut m = Message { sent: time, ..Message::default() };
    let mut rest = text;
    let mut kind = Kind::Failure;
    loop {
        if let Some(more) = rest.strip_prefix("F=<") {
            let (sender, more) = unquoted(more, ">")?;
            m.sender = sender.to_owned();
            rest = more.trim_start();
        } else if let Some(what) = rest.strip_prefix("rejected ") {
            let (recipient, reason) = match what.strip_prefix("RCPT <") {
                Some(to) => unquoted(to, ">")?,
                None => ("", &what[what.find(": ")?..]),
            };
            let (recipient, message) = (recipient.to_owned(), reason.trim_start_matches(':').trim().to_owned());
            let a = Attempt { delivered_to: recipient.clone(), recipient, message, ..Attempt::empty(kind, time) };
            if !m.ip.is_empty() {
                m.program.clear();
            }
            return Some((m, a));
        } else {
            let (word, more) = rest.split_once(' ')?;
            if word == "temporarily" {
                kind = Kind::Defer;
            } else {
                about_sender(&mut m, word);
            }
            rest = more;
        }
    }
}

/// Follows messages from their arrival to their end.
#[derive(Default)]
pub struct Follower {
    open: HashMap<String, Message>,
}

impl Follower {
    pub fn line(&mut self, line: &str, tell: &mut dyn FnMut(Event)) {
        let Some((time, rest)) = time(line) else { return };
        let Some((id, text)) = id(rest) else {
            if let Some((m, a)) = refusal(time, rest) {
                tell(Event::Refused(&m, a));
            }
            return;
        };
        if let Some(text) = text.strip_prefix("<= ") {
            if let Some(mut m) = arrival(id, time, text) {
                // Its spam score came first.
                m.spam = self.open.remove(id).and_then(|m| m.spam);
                tell(Event::Arrived(&mut m));
                self.open.insert(id.into(), m);
            }
            return;
        }
        if let Some(score) = text.strip_prefix("spam_score=") {
            let m = Message { spam: score.parse().ok(), ..Message::default() };
            self.open.insert(id.into(), m);
            return;
        }
        if let Some(end) = text.strip_prefix("Completed") {
            if let Some(m) = self.open.remove(id) {
                tell(Event::Done(&m, end.trim().strip_prefix("QT=").map_or(0, seconds)));
            }
            return;
        }
        let Some((sign, text)) = text.split_at_checked(3) else { return };
        let kind = match sign {
            "=> " | "-> " | ">> " => Kind::Success,
            "== " => Kind::Defer,
            "** " => Kind::Failure,
            _ => {
                if let Some((m, a)) = refusal(time, &format!("{sign}{text}")) {
                    self.open.remove(id);
                    tell(Event::Refused(&m, a));
                }
                return;
            }
        };
        let Some(a) = attempt(kind, time, text) else { return };
        // What arrived before the oldest log is known only by its deliveries.
        let m =
            self.open.entry(id.into()).or_insert_with(|| Message { id: id.into(), sent: time, ..Message::default() });
        let first = m.tried.insert(a.recipient.to_ascii_lowercase());
        // Exim says this at every look at the queue until it is time again.
        if kind == Kind::Defer && !first && a.message.starts_with("retry time not reached") {
            return;
        }
        tell(Event::Tried(m, a));
    }

    pub fn end(&self, tell: &mut dyn FnMut(Event)) {
        let mut all: Vec<_> = self.open.values().collect();
        all.sort_by_key(|m| m.sent);
        for m in all {
            m.waiting().for_each(|r| tell(Event::Waiting(m, r)));
        }
    }
}

/// Reads logs, the oldest first.
pub fn read(logs: Vec<Box<dyn Read + Send>>, tell: &mut dyn FnMut(Event)) -> io::Result<()> {
    let mut follower = Follower::default();
    for log in logs {
        let mut log = io::BufReader::with_capacity(1 << 16, log);
        let mut line = Vec::new();
        while {
            line.clear();
            (&mut log).take(LONGEST).read_until(b'\n', &mut line)?
        } > 0
        {
            // The last line can be half written.
            if line.pop() == Some(b'\n') {
                follower.line(&String::from_utf8_lossy(&line), tell);
            }
        }
    }
    follower.end(tell);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = r#"2026-12-23 23:08:51 +0000 exim 4.97 daemon started: pid=6254, -q2s, listening for SMTP on port 25
2026-12-24 01:08:55 +0200 1xgVS3-000000001hY-2ATk spam_score=-12
2026-12-24 01:08:55 +0200 1xgVS3-000000001hY-2ATk <= stranger@out.example H=mail.out.example (helo.example) [192.0.2.7]:4711 P=esmtp S=287 id=x A=plain:info@one.example S=1 for nobody@else.example@x for info@one.example fw@one.example
2026-12-24 01:08:55 +0200 1xgVS3-000000001hY-2ATk => ann <fw@one.example> R=mailbox T=mailbox C="250 2.0.0 <ann@two.example> 3sHEJIdULGuWGQAAg+zDdQ Saved"
2026-12-24 01:08:55 +0200 1xgVS3-000000001hY-2ATk -> out@far.example <fw@one.example> R=relay T=remote_smtp H=mx.far.example [2001:db8::1] X=TLS1.3:A:256 CV=yes C="250 ok "really"" QT=1m3s
2026-12-23 23:08:55 +0000 1xgVS3-000000001hY-2ATk == info@one.example R=mailbox T=mailbox defer (-44) H=127.0.0.1 [127.0.0.1]: SMTP error: 451 R=x T=y
2026-12-23 23:08:57 +0000 1xgVS3-000000001hY-2ATk == info@one.example routing defer (-52): retry time not reached
2026-12-23 23:09:55 +0000 1xgVS3-000000001hY-2ATk ** |/home/one/a: b (prog@one.example) <info@one.example> R=forwarder T=address_pipe: Child process returned 127
2026-12-23 23:09:55 +0000 1xgVS3-000000001hY-2ATk => :blackhole: <hole@one.example> R=forwarder
2026-12-23 23:09:55 +0000 1xgVS3-000000001hY-2ATk ** gone@one.example <ch@two.example> R=forwarder: Moved away
2026-12-23 23:09:55 +0000 1xgVS3-000000001hY-2ATk ** one@vm: Unrouteable address
2026-12-23 23:09:55 +0000 1xgVS3-000000001hY-2ATk Completed QT=1h2m3s
2026-12-23 23:08:56 +0000 1xgVS4-000000001iM-0c8r <= "a b"@far.example U=root P=local S=284 for one "a for b"@far.example
2026-12-23 23:08:56 +0000 1xgVS4-000000001iM-0c8r => a for b@far.example <"a for b"@far.example> R=relay T=remote_smtp H=127.0.0.1 [127.0.0.1] C="250 ok"
2026-12-23 23:08:57 +0000 H=([127.0.0.1]) [127.0.0.1] X=TLS1.3:A:256 CV=no F=<info@one.example> A=plain:info@one.example rejected RCPT <gone@one.example>: Moved away
2026-12-23 23:08:57 +0000 H=x [192.0.2.7] F=<"a> A=plain:info@one.example rejected RCPT <b"@x.example> temporarily rejected RCPT <"q> r"@one.example>: Restricted
2026-12-23 23:08:57 +0000 1xgVQy-000000001Jq-0OgV H=(x) [127.0.0.1] F=<info@one.example> A=login:info@one.example rejected after DATA: Not yours: really
2026-12-23 23:08:57 +0000 no host name found for IP address 192.0.2.7
nonsense
2026-12-23 23:08:57 +0000 1xgVQy-000000001Jq-0OgV => half"#;

    fn events() -> Vec<String> {
        let mut all = vec![];
        let short = |a: &Attempt| {
            format!(
                "{:?} {} [{}] {}/{} {} {}: {}",
                a.kind, a.recipient, a.delivered_to, a.router, a.transport, a.host, a.ip, a.message
            )
        };
        read(vec![Box::new(LOG.as_bytes())], &mut |e| {
            all.push(match e {
                Event::Arrived(m) => format!("{m:?}"),
                Event::Tried(_, a) => short(&a),
                Event::Refused(m, a) => format!("{} {} {} {}", m.sender, m.ip, m.login, short(&a)),
                Event::Done(m, s) => format!("done {} {s}", m.id),
                Event::Waiting(m, r) => format!("waiting {} {r}", m.sender),
            });
        })
        .unwrap();
        all
    }

    #[test]
    fn a_message_is_followed_from_its_arrival_to_its_end() {
        let all = events();
        for part in [
            "sent: 1798067335, sender: \"stranger@out.example\", host: \"mail.out.example\", ip: \"192.0.2.7\", auth: \"\", login: \"\"",
            "size: 287, recipients: [\"info@one.example\", \"fw@one.example\"], spam: Some(-12)",
        ] {
            assert!(all[0].contains(part), "{part} is not in {}", all[0]);
        }
        assert_eq!(
            all[1..8],
            [
                "Success fw@one.example [ann@two.example] mailbox/mailbox  : 250 2.0.0 <ann@two.example> 3sHEJIdULGuWGQAAg+zDdQ Saved",
                "Success fw@one.example [out@far.example] relay/remote_smtp mx.far.example 2001:db8::1: 250 ok \"really\"",
                "Defer info@one.example [info@one.example] mailbox/mailbox 127.0.0.1 127.0.0.1: SMTP error: 451 R=x T=y",
                "Failure info@one.example [|/home/one/a: b] forwarder/address_pipe  : Child process returned 127",
                "Success hole@one.example [:blackhole:] forwarder/  : ",
                "Failure ch@two.example [gone@one.example] forwarder/  : Moved away",
                "Failure one@vm [one@vm] /  : Unrouteable address",
            ]
        );
        assert_eq!(all[8], "done 1xgVS3-000000001hY-2ATk 3723");
    }

    #[test]
    fn nobody_writes_a_line_for_somebody_else() {
        let all = events();
        assert!(
            all[9].contains("program: \"root\"") && all[9].contains("\"one\", \"\\\"a for b\\\"@far.example\""),
            "{}",
            all[9]
        );
        assert_eq!(
            all[11..],
            [
                "info@one.example 127.0.0.1 info@one.example Failure gone@one.example [gone@one.example] /  : Moved away",
                "\"a> A=plain:info@one.example rejected RCPT <b\"@x.example 192.0.2.7  Defer \"q> r\"@one.example [\"q> r\"@one.example] /  : Restricted",
                "info@one.example 127.0.0.1 info@one.example Failure  [] /  : Not yours: really",
                "waiting \"a b\"@far.example one",
            ]
        );
    }

    #[test]
    fn times_have_their_zone() {
        assert_eq!(time("2026-12-24 01:08:55 +0200 x"), Some((1798067335, "x")));
        assert_eq!(time("2026-12-23 18:38:55 -0430 x"), Some((1798067335, "x")));
        assert!(time("2026-12-24 01:08:5").is_none() && time("ä026-12-24 01:08:55 +0200 x").is_none());
        assert_eq!((seconds("0s"), seconds("1w1d1h1m1s"), seconds("")), (0, 694861, 0));
    }
}
