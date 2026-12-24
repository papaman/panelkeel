//! A small client for PHP's FastCGI protocol. Bodies pass through in pieces,
//! because an import or an export can be larger than the memory.

use axum::body::{Body, Bytes, HttpBody};
use http_body::Frame;
use std::future::poll_fn;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::mpsc;
use tokio::time::timeout;

const BEGIN: u8 = 1;
const END: u8 = 3;
const PARAMS: u8 = 4;
const STDIN: u8 = 5;
const STDOUT: u8 = 6;
const STDERR: u8 = 7;
/// What one record may carry.
const MOST: usize = 0xFFFF;
const MAX_HEADERS: usize = 64 * 1024;
/// How long either side may do nothing. PHP itself gives up earlier.
const SILENCE: Duration = Duration::from_secs(1230);

type Headers = Vec<(String, String)>;

pub struct Answer {
    pub status: u16,
    pub headers: Headers,
    pub body: Body,
}

/// The pieces of an answer, as PHP sends them.
struct Pieces(mpsc::Receiver<io::Result<Bytes>>);

impl HttpBody for Pieces {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        self.0.poll_recv(cx).map(|piece| piece.map(|p| p.map(Frame::data)))
    }
}

fn record(kind: u8, content: &[u8]) -> Vec<u8> {
    let len = u16::try_from(content.len()).unwrap_or_default().to_be_bytes();
    [&[1, kind, 0, 1, len[0], len[1], 0, 0], content].concat()
}

fn encoded(params: &[(impl AsRef<str>, String)]) -> Vec<u8> {
    let mut all = Vec::new();
    for (name, value) in params {
        let name = name.as_ref();
        for len in [name.len(), value.len()] {
            match u8::try_from(len) {
                Ok(short) if short < 0x80 => all.push(short),
                _ => all.extend((u32::try_from(len).unwrap_or_default() | 0x8000_0000).to_be_bytes()),
            }
        }
        all.extend(name.as_bytes());
        all.extend(value.as_bytes());
    }
    let mut out = record(BEGIN, &[0, 1, 0, 0, 0, 0, 0, 0]);
    all.chunks(MOST).for_each(|c| out.extend(record(PARAMS, c)));
    out.extend(record(PARAMS, &[]));
    out
}

async fn send(mut to: impl AsyncWriteExt + Unpin, head: Vec<u8>, body: Body) -> io::Result<()> {
    to.write_all(&head).await?;
    let mut body = pin!(body);
    while let Some(frame) = timeout(SILENCE, poll_fn(|cx| body.as_mut().poll_frame(cx))).await? {
        if let Ok(data) = frame.map_err(io::Error::other)?.into_data() {
            for piece in data.chunks(MOST) {
                to.write_all(&record(STDIN, piece)).await?;
            }
        }
    }
    to.write_all(&record(STDIN, &[])).await
}

/// The next piece of output, or nothing at the end.
async fn receive(from: &mut (impl AsyncReadExt + Unpin)) -> io::Result<Option<Vec<u8>>> {
    loop {
        let mut head = [0; 8];
        timeout(SILENCE, from.read_exact(&mut head)).await??;
        let mut content = vec![0; usize::from(u16::from_be_bytes([head[4], head[5]]))];
        timeout(SILENCE, from.read_exact(&mut content)).await??;
        from.read_exact(&mut vec![0; usize::from(head[6])]).await?;
        match head[1] {
            STDOUT if !content.is_empty() => return Ok(Some(content)),
            // It can quote the customer's data, so the log only learns that there was something.
            STDERR if !content.is_empty() => panelkeel_log::debug!("a program reported a problem to PHP"),
            END => return Ok(None),
            _ => {}
        }
    }
}

/// Splits what came so far into headers and the start of the body, once the headers are complete.
fn split(so_far: &[u8]) -> Option<(u16, Headers, &[u8])> {
    let at = so_far.windows(4).position(|w| w == b"\r\n\r\n")?;
    let lines = String::from_utf8_lossy(&so_far[..at]);
    let mut headers: Headers = lines
        .split("\r\n")
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let status = headers.iter().find(|(n, _)| n == "status").and_then(|(_, v)| v.get(..3)?.parse().ok());
    headers.retain(|(n, _)| n != "status");
    let moved = headers.iter().any(|(n, _)| n == "location");
    Some((status.unwrap_or(if moved { 302 } else { 200 }), headers, &so_far[at + 4..]))
}

/// `held` is dropped once the whole answer is through.
pub async fn call(
    socket: &str,
    params: &[(impl AsRef<str>, String)],
    body: Body,
    held: impl Send + 'static,
) -> io::Result<Answer> {
    let (from, to) = UnixStream::connect(socket).await?.into_split();
    // PHP may answer before it has read everything. If the visitor stops sending,
    // the connection closes without the end mark, so nothing half is imported as whole.
    let sending = tokio::spawn(send(to, encoded(params), body));
    let mut from = BufReader::new(from);
    let mut so_far = Vec::new();
    let (status, headers, start) = loop {
        match receive(&mut from).await? {
            Some(piece) if so_far.len() < MAX_HEADERS => so_far.extend(piece),
            _ => return Err(io::Error::other("PHP gave no complete answer")),
        }
        if let Some((status, headers, rest)) = split(&so_far) {
            break (status, headers, Bytes::copy_from_slice(rest));
        }
    };
    let (pieces, output) = mpsc::channel(4);
    tokio::spawn(async move {
        let _held = held;
        let mut next = Ok(Some(start));
        // Ends early when the visitor is gone. That closes the connection.
        while let Some(piece) = next.transpose() {
            let stop = piece.is_err();
            // Somebody who stops reading must not keep PHP busy.
            if !matches!(timeout(SILENCE, pieces.send(piece)).await, Ok(Ok(()))) || stop {
                break;
            }
            next = receive(&mut from).await.map(|p| p.map(Bytes::from));
        }
        sending.abort();
    });
    Ok(Answer { status, headers, body: Body::new(Pieces(output)) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_values_get_long_lengths() {
        let all = encoded(&[("A", "x".repeat(200))]);
        assert_eq!(&all[..16], [1, BEGIN, 0, 1, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&all[16..30], [1, PARAMS, 0, 1, 0, 206, 0, 0, 1, 0x80, 0, 0, 200, b'A']);
        assert_eq!(&all[all.len() - 8..], [1, PARAMS, 0, 1, 0, 0, 0, 0]);
    }

    #[test]
    fn answers_are_split_after_the_headers() {
        assert!(split(b"Status: 404 Not Found\r\nA: b\r\n").is_none());
        let (status, headers, rest) = split(b"Status: 404 Not Found\r\nA: b:c\r\n\r\nx\r\n\r\ny").unwrap();
        assert_eq!((status, rest), (404, b"x\r\n\r\ny".as_slice()));
        assert_eq!(headers, [("a".to_owned(), "b:c".to_owned())]);
        assert_eq!(split(b"Location: /x\r\n\r\n").unwrap().0, 302);
    }
}
