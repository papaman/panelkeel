//! What the program writes to people. The texts are our own.

use crate::message::{Headers, plain};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use panelkeel_proto::verify::Template;
use regex::Regex;
use std::sync::LazyLock;

/// Documented.
const MOST: usize = 4096;

/// For a page where people confirm. There is none here, so its part of a text is left out.
static WEB: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)%if can_verify_web%.*?%endif%\n?").expect("a constant"));

pub fn file(t: Template) -> &'static str {
    match t {
        Template::Blacklist => "blacklist.txt",
        Template::Verify => "verify.txt",
        Template::VerifyReleased => "verifyreleased.txt",
        Template::ReturnVerify => "returnverify.txt",
    }
}

pub fn default(t: Template) -> &'static str {
    match t {
        Template::Verify => {
            "To: %email%\nSubject: verify#%msgid%\n\n\
             Hello,\n\n\
             %fromname% does not know your address yet, so your message “%subject%” is waiting.\n\
             To have it delivered, answer this message and leave its subject as it is.\n\
             You need to do this only once.\n\n\
             If you did not write to %acct%, somebody used your address. Then do nothing.\n"
        }
        Template::VerifyReleased => {
            "To: %email%\nSubject: Re: %subject%\n\n\
             Thank you. Your message was delivered, and later ones will not wait.\n"
        }
        Template::ReturnVerify => {
            "To: %email%\nSubject: Re: %subject%\n\n\
             Your answer did not match a message that is waiting. It may have been delivered or deleted already.\n\
             Please send your message to %acct% again.\n"
        }
        Template::Blacklist => {
            "To: %email%\nSubject: Re: %subject%\n\n\
             %acct% does not take mail from your address. Your message was deleted.\n"
        }
    }
}

fn split(text: &str) -> (Vec<(String, String)>, String) {
    let text = text.replace("\r\n", "\n");
    let (head, body) = text.split_once("\n\n").unwrap_or((&text, ""));
    let line = |l: &str| l.split_once(':').map_or((l.into(), String::new()), |(n, v)| (n.into(), v.trim().into()));
    (head.lines().map(line).collect(), body.into())
}

pub fn check(t: Template, text: &str) -> Result<(), String> {
    if text.len() > MOST {
        return Err(format!("A text can have {MOST} bytes at most."));
    }
    let (head, body) = split(text);
    if text.contains('\0') || body.trim().is_empty() {
        return Err("The text needs an empty line after its first lines, and something below it.".into());
    }
    let has = |name: &str, value: &str| head.iter().any(|(n, v)| n.eq_ignore_ascii_case(name) && v == value);
    if !has("To", "%email%") {
        return Err("The text must have the line “To: %email%”.".into());
    }
    if t == Template::Verify && !has("Subject", "verify#%msgid%") {
        return Err("The text must have the line “Subject: verify#%msgid%”.".into());
    }
    let known = |n: &str| ["To", "Subject"].iter().any(|k| k.eq_ignore_ascii_case(n));
    match head.iter().find(|(n, _)| !known(n)) {
        Some((n, _)) => Err(format!("“{}” cannot be set. Only “To” and “Subject” can.", n.escape_debug())),
        None => Ok(()),
    }
}

pub struct Values<'a> {
    pub to: &'a str,
    pub from: &'a str,
    pub from_name: &'a str,
    pub account: &'a str,
    pub id: &'a str,
    pub about: &'a Headers,
}

/// A complete message.
pub fn write(text: &str, v: &Values) -> String {
    let (head, body) = split(&WEB.replace_all(text, ""));
    let name = if v.from_name.is_empty() { v.account } else { v.from_name };
    // One pass, so that a subject cannot bring in other variables.
    static VARIABLE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new("%(email|fromname|subject|acct|msgid|headers)%").expect("a constant"));
    let fill = |text: &str, headers: &str| {
        let value = |c: &regex::Captures| match &c[1] {
            "email" => v.to.to_owned(),
            "fromname" => name.to_owned(),
            "subject" => v.about.subject(),
            "acct" => v.account.to_owned(),
            "msgid" => v.id.to_owned(),
            _ => headers.to_owned(),
        };
        VARIABLE.replace_all(text, value).into_owned()
    };
    let subject = head.iter().find(|(n, _)| n.eq_ignore_ascii_case("subject")).map_or("", |(_, s)| s.as_str());
    let sender = if v.from_name.is_empty() { v.from.to_owned() } else { format!("{} <{}>", word(v.from_name), v.from) };
    format!(
        "From: {sender}\nTo: {}\nSubject: {}\nAuto-Submitted: auto-replied\nMIME-Version: 1.0\n\
         Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n{}",
        v.to,
        word(&fill(subject, "")),
        fill(&body, &v.about.text())
    )
}

/// Text for a header. Only letters, numbers and the marks of our own subjects stay as they are.
fn word(text: &str) -> String {
    let text = plain(text);
    let simple = |c: char| c.is_ascii_alphanumeric() || " #:.!?-_'".contains(c);
    if text.chars().all(simple) && text.len() < 200 {
        // A point is not allowed in a name without quotes.
        return if text.contains(['.', ':']) && !text.starts_with("Re:") { format!("\"{text}\"") } else { text };
    }
    let chars: Vec<char> = text.chars().take(200).collect();
    let part = |c: &[char]| format!("=?utf-8?B?{}?=", STANDARD.encode(c.iter().collect::<String>()));
    chars.chunks(11).map(part).collect::<Vec<_>>().join("\n ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use panelkeel_proto::verify::TEMPLATES;

    #[test]
    fn the_texts_are_complete() {
        for t in TEMPLATES {
            check(t, default(t)).unwrap();
        }
        assert!(check(Template::Verify, default(Template::Blacklist)).is_err());
        assert!(check(Template::Blacklist, "To: %email%\nBcc: all@x.example\n\nx").is_err());
        assert!(check(Template::Blacklist, "To: x@y.example\n\nx").is_err());
    }

    #[test]
    fn strangers_cannot_add_to_a_text() {
        let about = Headers::read("Subject: =?utf-8?Q?a=0ABcc:_x@y.example_%headers%?=\n\n".as_bytes());
        let v = Values {
            to: "s@b.example",
            from: "me@a.example",
            from_name: "Me: \"I\"",
            account: "me",
            id: "abc",
            about: &about,
        };
        let text = write(
            "To: %email%\nSubject: Re: %subject%\n\n%if can_verify_web%link%endif%id %msgid% %subject%\n%headers%",
            &v,
        );
        assert_eq!(text.lines().filter(|l| l.starts_with("Bcc")).count(), 0, "{text}");
        assert!(!text.contains("link") && text.contains("id abc a Bcc: x@y.example %headers%"), "{text}");
        assert!(text.contains("\nSubject: =?utf-8?B?") && text.starts_with("From: =?utf-8?B?"));
        assert!(write(default(Template::Verify), &v).contains("\nSubject: verify#abc\n"));
    }
}
