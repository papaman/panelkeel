//! Digest sign-in (RFC 7616), for clients that must not send a password on a
//! connection without encryption. The broker knows the secrets. This side
//! makes sure that an answer belongs to this request and is used once.

use axum::http::{HeaderMap, Method, Uri, header};
use panelkeel_proto::webdisk::{REALM, md5};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const LIFETIME: Duration = Duration::from_secs(300);
const MOST_NONCES: usize = 10_000;

pub struct Nonces {
    key: [u8; 32],
    began: Instant,
    /// The highest count of each nonce, and which of the 64 before it were used.
    used: Mutex<HashMap<String, (u64, u64)>>,
}

/// What a client answered.
pub struct Answer {
    pub user: String,
    /// What the broker needs besides the secret.
    pub question: String,
    pub response: String,
}

pub enum Checked {
    Good(Answer),
    /// The right form, but too old. The client tries again without asking anybody.
    Stale,
    Bad,
}

impl Nonces {
    pub fn new() -> std::io::Result<Self> {
        let mut key = [0; 32];
        getrandom::fill(&mut key).map_err(std::io::Error::other)?;
        Ok(Self { key, began: Instant::now(), used: Mutex::default() })
    }

    /// The time in it, signed. So a stranger who asks for many costs no memory.
    fn nonce(&self, time: u64, random: &str) -> String {
        let sign = Sha256::new().chain_update(self.key).chain_update(format!("{time:016x}{random}")).finalize();
        let sign: String = sign.iter().take(16).map(|b| format!("{b:02x}")).collect();
        format!("{time:016x}{random}{sign}")
    }

    pub fn challenge(&self, stale: bool) -> String {
        let mut random = [0; 8];
        // Without it, two clients of the same second share a nonce, and one of them asks again.
        let _ = getrandom::fill(&mut random);
        let random: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let nonce = self.nonce(self.began.elapsed().as_secs(), &random);
        let stale = if stale { ", stale=true" } else { "" };
        format!("Digest realm=\"{REALM}\", qop=\"auth\", algorithm=MD5, nonce=\"{nonce}\"{stale}")
    }

    fn is_fresh(&self, nonce: &str) -> Option<bool> {
        let time = u64::from_str_radix(nonce.get(..16)?, 16).ok()?;
        if self.nonce(time, nonce.get(16..32)?) != nonce {
            return None;
        }
        Some(self.began.elapsed().as_secs().checked_sub(time)? <= LIFETIME.as_secs())
    }

    /// Whether this count of the nonce is new. Requests can arrive in another order.
    fn count(&self, nonce: &str, count: u64) -> bool {
        let mut used = self.used.lock().unwrap_or_else(|e| e.into_inner());
        if used.len() >= MOST_NONCES && !used.contains_key(nonce) {
            used.retain(|n, _| self.is_fresh(n) == Some(true));
            if used.len() >= MOST_NONCES {
                return false;
            }
        }
        let (highest, before) = used.entry(nonce.to_owned()).or_insert((0, 0));
        if count > *highest {
            let step = count - *highest;
            // The old highest moves into the history.
            *before = if step >= 64 { 0 } else { (*before << step) | (1 << (step - 1)) };
            *highest = count;
            return true;
        }
        let bit = match highest.checked_sub(count) {
            Some(back @ 1..=64) => 1u64 << (back - 1),
            _ => return false,
        };
        let new = *before & bit == 0;
        *before |= bit;
        new
    }

    pub fn check(&self, text: &str, method: &Method, uri: &Uri, headers: &HeaderMap) -> Checked {
        let all = fields(text);
        let get = |name: &str| all.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str());
        let read = || {
            let (user, nonce, target) = (get("username")?, get("nonce")?, get("uri")?);
            let (count, theirs, response) = (get("nc")?, get("cnonce")?, get("response")?);
            let plain = get("realm")? == REALM
                && get("qop")? == "auth"
                && get("algorithm").is_none_or(|a| a.eq_ignore_ascii_case("MD5"))
                && response.len() == 32
                && count.len() == 8;
            let number = u64::from_str_radix(count, 16).ok()?;
            if !plain || !is_here(target, uri, headers) {
                return None;
            }
            let request = md5(&format!("{method}:{target}"));
            let question = format!("{nonce}:{count}:{theirs}:auth:{request}");
            let answer = Answer { user: user.into(), question, response: response.to_ascii_lowercase() };
            Some((answer, nonce, number))
        };
        let Some((answer, nonce, number)) = read() else { return Checked::Bad };
        match self.is_fresh(nonce) {
            None => Checked::Stale,
            Some(true) if self.count(nonce, number) => Checked::Good(answer),
            Some(_) => Checked::Stale,
        }
    }
}

/// Whether the address that was signed is the one of the request.
fn is_here(target: &str, uri: &Uri, headers: &HeaderMap) -> bool {
    let here = uri.path_and_query().map_or("/", |p| p.as_str());
    let host = headers.get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    target == here || target.strip_prefix("http://").and_then(|t| t.strip_prefix(host)) == Some(here)
}

/// `name=value, name="quoted value"`, with names in small letters.
fn fields(text: &str) -> Vec<(String, String)> {
    let mut all = vec![];
    let mut rest = text.trim_start();
    while let Some((name, after)) = rest.split_once('=') {
        let name = name.trim_matches([' ', ',', '\t']).to_ascii_lowercase();
        let after = after.trim_start();
        let mut value = String::new();
        if let Some(quoted) = after.strip_prefix('"') {
            let mut end = quoted.len();
            let mut chars = quoted.char_indices();
            while let Some((at, c)) = chars.next() {
                match c {
                    '"' => {
                        end = at + 1;
                        break;
                    }
                    '\\' => value.extend(chars.next().map(|(_, c)| c)),
                    c => value.push(c),
                }
            }
            rest = &quoted[end..];
        } else {
            let end = after.find(',').unwrap_or(after.len());
            value.push_str(after[..end].trim());
            rest = &after[end..];
        }
        all.push((name, value));
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nonce(n: &Nonces) -> String {
        fields(n.challenge(false).strip_prefix("Digest ").unwrap()).into_iter().find(|(n, _)| n == "nonce").unwrap().1
    }

    #[test]
    fn an_answer_counts_once_and_only_for_its_request() {
        let nonces = Nonces::new().unwrap();
        let nonce = nonce(&nonces);
        let text = |count: u32, uri: &str, nonce: &str| {
            format!(
                "username=\"a\\\"b, c\", realm=\"{REALM}\", nonce=\"{nonce}\", uri=\"{uri}\", qop=auth, nc={count:08x}, \
                 cnonce=\"x\", response=\"{}\", algorithm=MD5",
                "0".repeat(32)
            )
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, "s.example:2077".parse().unwrap());
        let check = |text: &str| nonces.check(text, &Method::GET, &"/a?b=c".parse().unwrap(), &headers);
        let Checked::Good(answer) = check(&text(1, "/a?b=c", &nonce)) else { panic!() };
        assert_eq!(answer.user, "a\"b, c");
        assert_eq!(answer.question, format!("{nonce}:00000001:x:auth:{}", md5("GET:/a?b=c")));
        assert!(matches!(check(&text(1, "/a?b=c", &nonce)), Checked::Stale), "twice");
        assert!(matches!(check(&text(9, "http://s.example:2077/a?b=c", &nonce)), Checked::Good(_)));
        assert!(matches!(check(&text(8, "/a?b=c", &nonce)), Checked::Good(_)), "in another order");
        assert!(matches!(check(&text(8, "/a?b=c", &nonce)), Checked::Stale));
        assert!(matches!(check(&text(10, "/other", &nonce)), Checked::Bad));
        let forged = format!("{}{}", &nonce[..nonce.len() - 1], if nonce.ends_with('0') { '1' } else { '0' });
        assert!(matches!(check(&text(1, "/a?b=c", &forged)), Checked::Stale));
        assert!(matches!(check("username=\"a"), Checked::Bad));
        let old = nonces.nonce(u64::MAX, "0123456789abcdef");
        assert_eq!(nonces.is_fresh(&old), None);
    }
}
