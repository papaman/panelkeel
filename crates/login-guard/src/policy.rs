//! Dovecot's auth policy protocol: small JSON requests over HTTP on the loopback address.

use crate::ask;
use anyhow::Context;
use panelkeel_proto::Secret;
use panelkeel_proto::security::{GuardOp, Service};
use serde_json::{Value, json};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const MOST_CONNECTIONS: usize = 200;
const MOST_BODY: usize = 64 * 1024;

pub fn serve() -> anyhow::Result<()> {
    // A port below 1024, so that no customer can take it while this program is down.
    let address = std::env::var("PANELKEEL_POLICY_ADDRESS").unwrap_or_else(|_| "127.0.0.1:579".into());
    // Every program on the server reaches the port, but only Dovecot knows this.
    let file = std::env::var("PANELKEEL_POLICY_KEY_FILE").context("PANELKEEL_POLICY_KEY_FILE")?;
    let key = std::fs::read_to_string(&file).with_context(|| file.clone())?.trim().to_owned();
    anyhow::ensure!(key.len() >= 32, "the key is too short");
    let listener = TcpListener::bind(&address).with_context(|| address.clone())?;
    let (key, open) = (Arc::new(key), Arc::new(AtomicUsize::new(0)));
    for stream in listener.incoming().flatten() {
        if open.fetch_add(1, Ordering::Relaxed) >= MOST_CONNECTIONS {
            open.fetch_sub(1, Ordering::Relaxed);
            continue;
        }
        let (key, open) = (key.clone(), open.clone());
        std::thread::spawn(move || {
            let _ = answer_all(&stream, &key);
            open.fetch_sub(1, Ordering::Relaxed);
        });
    }
    Ok(())
}

fn answer_all(stream: &TcpStream, key: &str) -> io::Result<()> {
    // Strangers get little time, and Dovecot opens a new connection when it needs one.
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut from = BufReader::new(stream);
    while let Some(request) = read(&mut from)? {
        let known = request.key.is_some_and(|k| same(k.as_bytes(), key.as_bytes()));
        let (status, body) =
            if known { ("200 OK", handle(&request.line, &request.body)) } else { ("403 Forbidden", json!({})) };
        let body = body.to_string();
        let mut to = stream;
        write!(
            to,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )?;
        if !known {
            break;
        }
    }
    Ok(())
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |all, (x, y)| all | (x ^ y)) == 0
}

struct Asked {
    line: String,
    key: Option<String>,
    body: Vec<u8>,
}

fn read(from: &mut impl BufRead) -> io::Result<Option<Asked>> {
    let bad = |why: &str| io::Error::new(io::ErrorKind::InvalidData, why.to_owned());
    let (mut line, mut key, mut length, mut left) = (String::new(), None, 0, 8192u64);
    loop {
        let mut text = String::new();
        let read = from.by_ref().take(left).read_line(&mut text)? as u64;
        left -= read;
        if read == 0 {
            return if line.is_empty() && left > 0 { Ok(None) } else { Err(bad("the request is incomplete")) };
        }
        let text = text.trim_end();
        if line.is_empty() {
            line = text.to_owned();
        } else if text.is_empty() {
            break;
        } else if let Some((name, value)) = text.split_once(':') {
            match name.to_ascii_lowercase().as_str() {
                "content-length" => length = value.trim().parse().map_err(|_| bad("wrong length"))?,
                "x-panelkeel-key" => key = Some(value.trim().to_owned()),
                _ => {}
            }
        }
    }
    if length > MOST_BODY {
        return Err(bad("the request is too long"));
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body)?;
    Ok(Some(Asked { line, key, body }))
}

/// -1 refuses, 0 lets Dovecot check the password.
fn handle(line: &str, body: &[u8]) -> Value {
    let allowed = json!({ "status": 0, "msg": "" });
    let Ok(v) = serde_json::from_slice::<Value>(body) else { return allowed };
    let text = |name: &str| v[name].as_str().unwrap_or_default().to_owned();
    // Without an address it is a question of the server itself, such as where to deliver.
    let Ok(ip) = text("remote").parse() else { return allowed };
    let user = text("login");
    let result = if line.contains("command=allow") {
        // A keyed hash that Dovecot makes. It is enough to notice the same password again.
        ask(GuardOp::Begin { service: Service::Mail, user, ip, password: Secret(text("pwhash")) })
    } else if line.contains("command=report") && v["success"] == true && v["policy_reject"] != true {
        ask(GuardOp::Succeeded { service: Service::Mail, user, ip })
    } else {
        // Begun attempts count as failed until they succeed, so there is nothing to tell.
        Ok(None)
    };
    match result {
        Ok(Some(false)) => json!({ "status": -1, "msg": "Too many wrong passwords. Try again later." }),
        Ok(_) => allowed,
        Err(e) => {
            panelkeel_log::warn!("the broker does not answer, so this sign-in was not limited: {e}");
            allowed
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_read_one_after_another() {
        let two = "POST /?command=allow HTTP/1.1\r\nX-PanelKeel-Key: k\r\nContent-Length: 2\r\n\r\n{}POST /b HTTP/1.1\r\n\r\n";
        let mut from = two.as_bytes();
        let first = read(&mut from).unwrap().unwrap();
        assert_eq!((first.key.as_deref(), first.body.as_slice()), (Some("k"), b"{}".as_slice()));
        assert_eq!(read(&mut from).unwrap().unwrap().line, "POST /b HTTP/1.1");
        assert!(read(&mut from).unwrap().is_none());
        for bad in [
            "GET / HTTP/1.1\r\nContent-Length: 99999999\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: x",
            "POST / HTTP/1.1\r\nContent-Length: 9\r\n\r\nx",
        ] {
            assert!(read(&mut bad.as_bytes()).is_err(), "{bad}");
        }
        let long = format!("GET / HTTP/1.1\r\n{}", "x: y\r\n".repeat(5000));
        assert!(read(&mut long.as_bytes()).is_err());
    }

    #[test]
    fn a_missing_broker_lets_everyone_try() {
        let body = br#"{"login":"bob","remote":"192.0.2.1","pwhash":"x"}"#;
        assert_eq!(handle("POST /?command=allow HTTP/1.1", body)["status"], 0);
        assert_eq!(handle("POST /?command=allow HTTP/1.1", b"nonsense")["status"], 0);
        assert!(same(b"abc", b"abc") && !same(b"abc", b"abd") && !same(b"", b"abc"));
    }
}
