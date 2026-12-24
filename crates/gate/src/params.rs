//! The beginning of a FastCGI request: one record that opens it, then its
//! parameters as names and values, which may be spread over many records.
//! <https://fastcgi-archives.github.io/FastCGI_Specification.html>

use std::io;
use tokio::io::{AsyncRead, AsyncReadExt};

const VERSION: u8 = 1;
const BEGIN: u8 = 1;
const PARAMS: u8 = 4;
const RESPONDER: [u8; 2] = [0, 1];
/// Apache allows about 800 KB of headers with its own limits.
const MOST: usize = 1 << 20;

/// The website's configuration sets this last, so no .htaccess can change it.
pub const POOL: &str = "PANELKEEL_POOL";
/// PHP takes settings from these, also those that only an administrator may change.
const SETTINGS: [&str; 2] = ["PHP_VALUE", "PHP_ADMIN_VALUE"];

#[derive(Debug, PartialEq)]
pub struct Beginning {
    /// The end of the socket's name: the account, and what else tells its pools apart.
    pub pool: String,
    /// The same beginning, as PHP gets it.
    pub bytes: Vec<u8>,
}

fn wrong(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

/// Reads exactly the beginning. What follows is the request's body.
pub async fn read(from: &mut (impl AsyncRead + Unpin)) -> io::Result<Beginning> {
    let (kind, id, open) = record(from).await?;
    if kind != BEGIN || open.len() != 8 || open[..2] != RESPONDER {
        return Err(wrong("not the beginning of a request"));
    }
    let mut params = Vec::new();
    loop {
        let (kind, its_id, content) = record(from).await?;
        if kind != PARAMS || its_id != id {
            return Err(wrong("something else between the parameters"));
        }
        if content.is_empty() {
            break;
        }
        if params.len() + content.len() > MOST {
            return Err(wrong("too many parameters"));
        }
        params.extend(content);
    }

    let mut pools = Vec::new();
    let mut kept = Vec::with_capacity(params.len());
    let mut rest = params.as_slice();
    while !rest.is_empty() {
        let before = rest;
        let (name, value) = (length(&mut rest)?, length(&mut rest)?);
        let (name, value) = (take(&mut rest, name)?, take(&mut rest, value)?);
        if name.eq_ignore_ascii_case(POOL.as_bytes()) {
            pools.push(value);
        } else if !SETTINGS.iter().any(|s| name.eq_ignore_ascii_case(s.as_bytes())) {
            kept.extend(&before[..before.len() - rest.len()]);
        }
    }
    let [pool] = pools[..] else { return Err(wrong("not exactly one pool")) };
    let good = |b: &u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.".contains(b);
    if pool.is_empty() || pool.len() > 64 || !pool.iter().all(good) {
        return Err(wrong("not the name of a pool"));
    }

    // Without the flag that keeps a connection open, PHP takes one request
    // from it. A second one would pass unread.
    let mut bytes = Vec::with_capacity(kept.len() + 64);
    add(&mut bytes, BEGIN, id, &[RESPONDER[0], RESPONDER[1], 0, 0, 0, 0, 0, 0]);
    kept.chunks(0xfff8).for_each(|part| add(&mut bytes, PARAMS, id, part));
    add(&mut bytes, PARAMS, id, &[]);
    Ok(Beginning { pool: String::from_utf8_lossy(pool).into_owned(), bytes })
}

async fn record(from: &mut (impl AsyncRead + Unpin)) -> io::Result<(u8, [u8; 2], Vec<u8>)> {
    let mut head = [0; 8];
    from.read_exact(&mut head).await?;
    let [version, kind, id1, id2, len1, len2, padding, _] = head;
    if version != VERSION {
        return Err(wrong("not FastCGI"));
    }
    let length = usize::from(u16::from_be_bytes([len1, len2]));
    let mut content = vec![0; length + usize::from(padding)];
    from.read_exact(&mut content).await?;
    content.truncate(length);
    Ok((kind, [id1, id2], content))
}

fn add(to: &mut Vec<u8>, kind: u8, id: [u8; 2], content: &[u8]) {
    let length = u16::try_from(content.len()).expect("callers pass less than 64 KB").to_be_bytes();
    to.extend([VERSION, kind, id[0], id[1], length[0], length[1], 0, 0]);
    to.extend(content);
}

fn take<'a>(from: &mut &'a [u8], length: usize) -> io::Result<&'a [u8]> {
    let (part, rest) = from.split_at_checked(length).ok_or_else(|| wrong("a parameter is cut off"))?;
    *from = rest;
    Ok(part)
}

/// One byte, or four if the first bit is set.
fn length(from: &mut &[u8]) -> io::Result<usize> {
    let first = take(from, 1)?[0];
    if first < 0x80 {
        return Ok(first.into());
    }
    let rest = take(from, 3)?;
    Ok(u32::from_be_bytes([first & 0x7f, rest[0], rest[1], rest[2]]) as usize)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(name: &str, value: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for text in [name, value] {
            match u8::try_from(text.len()) {
                Ok(n) if n < 0x80 => out.push(n),
                _ => out.extend((text.len() as u32 | 0x8000_0000).to_be_bytes()),
            }
        }
        out.extend(name.as_bytes());
        out.extend(value.as_bytes());
        out
    }

    /// Splits the parameters into records of `size` bytes. PHP should keep the connection open.
    fn request(pairs: &[(&str, &str)], size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        add(&mut out, BEGIN, [0, 1], &[0, 1, 1, 0, 0, 0, 0, 0]);
        let all: Vec<u8> = pairs.iter().flat_map(|(n, v)| pair(n, v)).collect();
        all.chunks(size).for_each(|c| add(&mut out, PARAMS, [0, 1], c));
        add(&mut out, PARAMS, [0, 1], &[]);
        out
    }

    fn run(bytes: &[u8]) -> io::Result<(Beginning, Vec<u8>)> {
        let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
        runtime.block_on(async {
            let mut from = bytes;
            read(&mut from).await.map(|b| (b, from.to_vec()))
        })
    }

    #[test]
    fn the_pool_is_found_and_settings_are_removed() {
        let long = "x".repeat(70_000);
        let good = [("SCRIPT_FILENAME", "/home/bob/public_html/a.php"), ("HTTP_COOKIE", long.as_str()), ("EMPTY", "")];
        let mut all = vec![("php_value", "auto_prepend_file=/tmp/x"), (POOL, "bob")];
        all.extend(good);
        all.push(("PHP_ADMIN_VALUE", "open_basedir=/"));
        for size in [1, 7, 1000, 0xffff] {
            let mut bytes = request(&all, size);
            bytes.extend(b"the body");
            let (b, rest) = run(&bytes).unwrap();
            assert_eq!((b.pool.as_str(), rest.as_slice()), ("bob", &b"the body"[..]));
            let mut wanted = request(&good, 0xfff8);
            wanted[10] = 0;
            assert_eq!(b.bytes, wanted, "one request for each connection, and nothing else changed");
        }
    }

    #[test]
    fn whoever_does_not_say_who_it_is_for_gets_nothing() {
        for pairs in [
            &[][..],
            &[("SCRIPT_FILENAME", "/x")],
            &[(POOL, "bob"), (POOL, "eve")],
            &[(POOL, "bob"), ("panelkeel_pool", "eve")],
            &[(POOL, "")],
            &[(POOL, "../bob")],
            &[(POOL, "bob/8.3")],
            &[(POOL, "Bob")],
        ] {
            assert!(run(&request(pairs, 100)).is_err(), "{pairs:?}");
        }
    }

    #[test]
    fn damaged_requests_are_refused() {
        let good = request(&[(POOL, "bob"), ("A", "b")], 1000);
        assert!(run(&good).is_ok());
        for end in 0..good.len() {
            assert!(run(&good[..end]).is_err(), "cut off at {end}");
        }
        for (at, value) in [(0, 2), (1, 4), (9, 2), (17, 5), (19, 9)] {
            let mut bad = good.clone();
            bad[at] = value;
            assert!(run(&bad).is_err(), "byte {at}");
        }
        // A length that points behind the end.
        let mut bad = Vec::new();
        add(&mut bad, BEGIN, [0, 1], &[0, 1, 0, 0, 0, 0, 0, 0]);
        add(&mut bad, PARAMS, [0, 1], &[0xff, 0xff, 0xff, 0xff, 1, b'A']);
        add(&mut bad, PARAMS, [0, 1], &[]);
        assert!(run(&bad).is_err());
        let huge = "x".repeat(1 << 20);
        assert!(run(&request(&[(POOL, "bob"), ("A", &huge)], 0xffff)).is_err());
    }
}
