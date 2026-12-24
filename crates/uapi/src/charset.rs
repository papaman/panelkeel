//! Character sets of the files that customers edit.

use encoding_rs::{Encoding, UTF_8, UTF_16BE, UTF_16LE, WINDOWS_1252};
use regex::Regex;
use std::sync::LazyLock;

pub enum Charset {
    /// Browsers treat this name as Windows-1252, which has more characters.
    Ascii,
    Other(&'static Encoding),
}

impl Charset {
    pub fn named(name: &str) -> Result<Self, String> {
        if ["ascii", "us-ascii"].contains(&name.to_ascii_lowercase().as_str()) {
            return Ok(Self::Ascii);
        }
        match Encoding::for_label(name.as_bytes()) {
            // These can only be read.
            Some(e) if e != UTF_16LE && e != UTF_16BE => Ok(Self::Other(e)),
            _ => Err(format!("The character set “{name}” is not supported.")),
        }
    }

    pub fn encode(&self, text: &str) -> Result<Vec<u8>, String> {
        let bad = || "The text has characters that this character set does not have.".to_owned();
        match self {
            Self::Ascii if text.is_ascii() => Ok(text.into()),
            Self::Ascii => Err(bad()),
            Self::Other(e) => {
                let (bytes, _, lost) = e.encode(text);
                if lost { Err(bad()) } else { Ok(bytes.into_owned()) }
            }
        }
    }

    pub fn decode(&self, bytes: &[u8]) -> String {
        match self {
            Self::Ascii => String::from_utf8_lossy(bytes).into_owned(),
            Self::Other(e) => e.decode_without_bom_handling(bytes).0.into_owned(),
        }
    }
}

/// A parameter that the caller says is in this character set. Parameters are
/// read as UTF-8, so other bytes are lost by now and must not be saved.
pub fn received<'a>(text: &'a str, from: &str) -> Result<&'a str, String> {
    let same = matches!(Charset::named(from)?, Charset::Other(e) if e == UTF_8);
    if same || text.is_ascii() {
        Ok(text)
    } else {
        Err("Send the content in UTF-8, with “from_charset” UTF-8.".into())
    }
}

static IN_HTML: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)(<meta\s[^>]*?charset\s*=\s*["']?)([a-z0-9_:.-]+)"#).ok());

fn begin(text: &str) -> &str {
    let end = (0..=text.len().min(4096)).rev().find(|n| text.is_char_boundary(*n));
    &text[..end.unwrap_or(0)]
}

pub fn detect(bytes: &[u8]) -> String {
    if std::str::from_utf8(bytes).is_ok() {
        return "UTF-8".into();
    }
    let head = String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]);
    let named = IN_HTML.as_ref().and_then(|r| r.captures(begin(&head))).map(|c| c[2].to_owned());
    if let Some(name) = named.filter(|n| matches!(Charset::named(n), Ok(Charset::Other(e)) if e != UTF_8)) {
        return name;
    }
    let mut detector = chardetng::EncodingDetector::new(chardetng::Iso2022JpDetection::Deny);
    detector.feed(bytes, true);
    let guess = detector.guess(None, chardetng::Utf8Detection::Deny);
    if guess == UTF_8 { WINDOWS_1252.name().into() } else { guess.name().into() }
}

/// Changes what a page says about its own character set, if it says something.
pub fn set_in_html(text: &str, to: &str) -> String {
    let found = IN_HTML.as_ref().and_then(|r| r.captures(begin(text))).and_then(|c| c.get(2));
    match found.filter(|m| !m.as_str().eq_ignore_ascii_case(to)) {
        Some(m) => format!("{}{to}{}", &text[..m.start()], &text[m.end()..]),
        None => text.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_files_are_read_and_written() {
        let greek = Charset::named("ISO-8859-7").unwrap();
        let text = "Καλημέρα σας, αυτή είναι μια παλιά σελίδα με ελληνικά.";
        let bytes = greek.encode(text).unwrap();
        let found = detect(&bytes);
        assert_eq!(Charset::named(&found).unwrap().decode(&bytes), text, "{found}");
        assert_eq!(detect("αβγ".as_bytes()), "UTF-8");
        assert!(greek.encode("日本").is_err());
        assert!(Charset::named("us-ascii").unwrap().encode("é").is_err());
        assert!(Charset::named("utf-16").is_err() && Charset::named("klingon").is_err());
        assert!(received("é", "ISO-8859-1").is_err() && received("e", "ISO-8859-1").is_ok());
        let page = b"<meta charset=\"windows-1253\">\xe1\xe2";
        assert_eq!(detect(page), "windows-1253");
        assert_eq!(set_in_html("<META charset='x-y'>a", "UTF-8"), "<META charset='UTF-8'>a");
    }
}
