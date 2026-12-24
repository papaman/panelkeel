//! The way between a terminal in the browser and the customer's shell. Nothing
//! that goes through is kept or logged.
//!
//! The browser sends a kind and its bytes, see [`Sent`], and gets what programs
//! print as binary messages. One text message at the end says why it ended.

use crate::site::{Caller, Site, pairs, place};
use axum::{
    extract::{
        FromRequestParts,
        ws::{CloseFrame, Message, WebSocket, WebSocketUpgrade},
    },
    http::{HeaderMap, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use panelkeel_api::Params;
use panelkeel_proto::terminal::{self, INPUT, Op, RESIZE, Size};
use panelkeel_proto::{Failure, Op as AnyOp, Reply, Request, SocketBroker, session::Service};
use serde_json::json;
use std::fs::File;
use std::net::IpAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::UnixStream;

/// How soon a terminal ends after its session, or after the account lost its shell.
const LOOK: Duration = Duration::from_secs(10);
/// What the browser may still have to draw. A program that prints more has to wait.
const AHEAD: usize = 512 * 1024;
/// What somebody typed or pasted and no program has read.
const WAITING: usize = 256 * 1024;
const LONGEST: usize = 64 * 1024;
/// For a browser that takes nothing.
const STUCK: Duration = Duration::from_secs(60);

pub fn is_one(site: &Site, parts: &Parts) -> bool {
    site.service == Service::Customer && place(parts).1 == ["terminal", "socket"]
}

/// Browsers let every site open such a connection, and send the cookie along. So the page itself must be ours.
fn from_here(headers: &HeaderMap) -> bool {
    let one = |name| {
        let mut all = headers.get_all(name).iter();
        all.next().filter(|_| all.next().is_none()).and_then(|v| v.to_str().ok())
    };
    let origin = one(header::ORIGIN).and_then(|o| o.strip_prefix("https://"));
    origin.is_some() && origin == one(header::HOST)
}

pub async fn serve(site: Arc<Site>, mut parts: Parts, ip: IpAddr) -> Response {
    let refused = |status: StatusCode| status.into_response();
    let (Some(token), true) = (place(&parts).0.map(str::to_owned), from_here(&parts.headers)) else {
        return refused(StatusCode::FORBIDDEN);
    };
    let query = Params::new(pairs(parts.uri.query().unwrap_or_default().as_bytes()));
    let number = |name| query.get(name).and_then(|v| v.parse().ok());
    let (Some(columns), Some(rows)) = (number("columns"), number("rows")) else {
        return refused(StatusCode::BAD_REQUEST);
    };
    let upgrade = match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
        Ok(u) => u.max_message_size(LONGEST).max_frame_size(LONGEST),
        Err(e) => return e.into_response(),
    };
    let asking = site.clone();
    let opened = tokio::task::spawn_blocking(move || {
        let caller = asking.caller(&parts.headers, Some(&token), ip).ok_or(Failure::AccessDenied)?;
        let op = AnyOp::Terminal(Op::Open { account: caller.user.clone(), size: Size { columns, rows } });
        let request = Request { auth: caller.auth(), op };
        match SocketBroker(&asking.socket).call_with_file(request) {
            Ok((Ok(Reply::Done), Some(file))) => Ok((caller, file)),
            Ok((Err(why), _)) => Err(why),
            other => {
                panelkeel_log::error!("no terminal: {:?}", other.map(|(outcome, _)| outcome.map(|_| ())));
                Err(Failure::Rejected("The server's account service is not available.".into()))
            }
        }
    })
    .await;
    match opened {
        Ok(Ok((caller, file))) => upgrade.on_upgrade(move |browser| run(site, caller, browser, file)),
        // A browser does not show the status of a refused connection to the page.
        Ok(Err(Failure::Rejected(why))) => upgrade.on_upgrade(move |browser| end(browser, "refused", why)),
        Ok(Err(_)) => refused(StatusCode::FORBIDDEN),
        Err(_) => refused(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn end(mut browser: WebSocket, why: &str, text: String) {
    let last = json!({ "ended": why, "text": text }).to_string();
    let close = CloseFrame { code: 1000, reason: "".into() };
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let _ = browser.send(Message::Text(last.into())).await;
        let _ = browser.send(Message::Close(Some(close))).await;
    })
    .await;
}

async fn run(site: Arc<Site>, caller: Caller, mut browser: WebSocket, file: File) {
    let shell = std::os::unix::net::UnixStream::from(OwnedFd::from(file));
    let shell = shell.set_nonblocking(true).and_then(|()| UnixStream::from_std(shell));
    let Ok(shell) = shell else { return };
    let typed = AtomicBool::new(false);
    let why = tokio::select! {
        why = pass_on(&mut browser, shell, &typed) => why,
        () = until_closed(site, caller, &typed) => "closed",
    };
    end(browser, why, String::new()).await;
}

/// Ends when the session has ended, or no longer gives a shell.
async fn until_closed(site: Arc<Site>, caller: Caller, typed: &AtomicBool) {
    let caller = Arc::new(caller);
    loop {
        tokio::time::sleep(LOOK).await;
        let used = typed.swap(false, Ordering::Relaxed);
        let (site, caller) = (site.clone(), caller.clone());
        let look =
            move || site.call(caller.auth(), AnyOp::Terminal(Op::StillOpen { account: caller.user.clone(), used }));
        if !matches!(tokio::task::spawn_blocking(look).await, Ok(Ok(_))) {
            return;
        }
    }
}

/// What the browser sends, by the first byte.
enum Sent {
    Typed(Vec<u8>),
    Resized(Vec<u8>),
    /// How many bytes of the output it has drawn since the last time.
    Drawn(usize),
}

fn sent(bytes: &[u8]) -> Option<Sent> {
    const DRAWN: u8 = 2;
    let (kind, rest) = bytes.split_first()?;
    Some(match *kind {
        INPUT => Sent::Typed(terminal::frame(INPUT, rest)?),
        RESIZE if rest.len() == 4 => Sent::Resized(terminal::frame(RESIZE, rest)?),
        DRAWN => Sent::Drawn(u32::from_be_bytes(rest.try_into().ok()?).try_into().ok()?),
        _ => return None,
    })
}

/// Reading and writing never wait for each other: a program can stop reading until somebody takes what it prints.
async fn pass_on(browser: &mut WebSocket, mut shell: UnixStream, typed: &AtomicBool) -> &'static str {
    let (mut from_shell, to_shell) = shell.split();
    let mut waiting: Vec<u8> = Vec::new();
    let mut ahead = 0;
    let mut space = vec![0; 16 * 1024];
    loop {
        tokio::select! {
            message = browser.recv(), if waiting.len() < WAITING => match message {
                Some(Ok(Message::Binary(bytes))) => match sent(&bytes) {
                    Some(Sent::Typed(frame)) => {
                        typed.store(true, Ordering::Relaxed);
                        waiting.extend(frame);
                    }
                    Some(Sent::Resized(frame)) => waiting.extend(frame),
                    Some(Sent::Drawn(n)) => ahead = ahead.saturating_sub(n),
                    None => return "broken",
                },
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Text(_))) => return "broken",
                Some(Ok(Message::Close(_)) | Err(_)) | None => return "left",
            },
            ready = to_shell.writable(), if !waiting.is_empty() => {
                match ready.and_then(|()| to_shell.try_write(&waiting)) {
                    Ok(n) => drop(waiting.drain(..n)),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => return "ended",
                }
            },
            read = from_shell.read(&mut space), if ahead < AHEAD => match read {
                Ok(n) if n > 0 => {
                    ahead += n;
                    let message = Message::Binary(space[..n].to_vec().into());
                    if !matches!(tokio::time::timeout(STUCK, browser.send(message)).await, Ok(Ok(()))) {
                        return "left";
                    }
                }
                _ => return "ended",
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_own_page_opens_one() {
        let headers = |all: &[(header::HeaderName, &str)]| {
            let mut out = HeaderMap::new();
            for (name, value) in all {
                out.append(name, value.parse().unwrap());
            }
            out
        };
        let (host, origin) = (header::HOST, header::ORIGIN);
        let ours = "https://panel.example:2083";
        assert!(from_here(&headers(&[(host.clone(), "panel.example:2083"), (origin.clone(), ours)])));
        for bad in [
            "https://evil.example",
            "https://panel.example",
            "http://panel.example:2083",
            "null",
            "https://panel.example:20830",
        ] {
            assert!(!from_here(&headers(&[(host.clone(), "panel.example:2083"), (origin.clone(), bad)])), "{bad}");
        }
        assert!(!from_here(&headers(&[(host.clone(), "panel.example:2083")])), "every browser says it");
        let two = [(host, "panel.example:2083"), (origin.clone(), ours), (origin, "https://evil.example")];
        assert!(!from_here(&headers(&two)));
    }

    #[test]
    fn the_browser_sends_three_kinds() {
        assert!(matches!(sent(&[0, b'l', b's']), Some(Sent::Typed(f)) if f == [0, 0, 2, b'l', b's']));
        assert!(matches!(sent(&[1, 0, 80, 0, 24]), Some(Sent::Resized(f)) if f == [1, 0, 4, 0, 80, 0, 24]));
        assert!(matches!(sent(&[2, 0, 0, 1, 0]), Some(Sent::Drawn(256))));
        for bad in [&[][..], &[1, 0], &[2, 0], &[3, 1]] {
            assert!(sent(bad).is_none());
        }
    }
}
