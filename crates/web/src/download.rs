//! Backups on their way to a browser. The broker answers with an open pipe,
//! and nothing of the content is kept here.

use axum::{
    body::{Body, Bytes},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use futures_util::{StreamExt, stream};
use panelkeel_api::Params;
use panelkeel_proto::backup::{Download, Skip};
use panelkeel_proto::{nodes, transfer};
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// A browser that takes nothing for this long has gone. The work behind it must end then.
const PATIENCE: Duration = Duration::from_secs(120);
const PIECE: usize = 64 * 1024;

/// What an address such as `?what=database&name=bob_shop` asks for.
pub fn wanted(query: &Params) -> Option<Download> {
    let name = query.text("name").map(str::to_owned);
    Some(match (query.text("what")?, name) {
        ("archive", Some(name)) => Download::Archive(name),
        ("database", Some(name)) => Download::Database(name),
        ("site", Some(id)) => Download::Site(id),
        ("forwarders", Some(domain)) => Download::Forwarders(domain),
        ("home", None) => Download::Home,
        ("filters", None) => Download::Filters,
        _ => return None,
    })
}

/// What an address such as `?account=bob&id=abcdefgh&skip=home` asks for. An account may leave out its own name.
pub fn archive(query: impl Iterator<Item = (String, String)>, user: &str) -> Option<transfer::Op> {
    let (mut account, mut id, mut skip) = (user.to_owned(), None, Skip::default());
    for (name, value) in query {
        match (name.as_str(), value.as_str()) {
            ("account", _) => account = value,
            ("id", _) => id = Some(value),
            ("skip", "home") => skip.home = true,
            ("skip", "databases") => skip.databases = true,
            _ => return None,
        }
    }
    Some(transfer::Op::Send { account, id: id?, skip })
}

/// What `?server=…&host=…&account=bob&id=…` asks for: the mail folder of an account
/// that another server has here.
pub fn mail_folder(query: impl Iterator<Item = (String, String)>, direction: nodes::Direction) -> Option<nodes::Op> {
    let mut all: BTreeMap<String, String> = BTreeMap::new();
    for (name, value) in query {
        if all.insert(name, value).is_some() {
            return None;
        }
    }
    let from = nodes::Parent { id: all.remove("server")?, host: all.remove("host")? };
    let (account, id) = (all.remove("account")?, all.remove("id")?);
    all.is_empty().then_some(nodes::Op::Stream { from, account, id, direction })
}

/// Passes on what the other server sends. False if it broke off.
pub async fn receive(body: Body, to: File) -> bool {
    let mut to = tokio::fs::File::from_std(to);
    let mut pieces = body.into_data_stream();
    loop {
        match tokio::time::timeout(PATIENCE, pieces.next()).await {
            Ok(None) => return to.flush().await.is_ok(),
            Ok(Some(Ok(piece))) if to.write_all(&piece).await.is_ok() => {}
            _ => return false,
        }
    }
}

pub fn send(name: &str, file: File) -> Response {
    // The broker's names have only these characters. Anything else could end the header.
    let plain = |c: char| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' };
    let name: String = name.chars().map(plain).collect();
    let (to, from) = mpsc::channel::<io::Result<Bytes>>(4);
    tokio::spawn(async move {
        let mut file = tokio::fs::File::from_std(file);
        loop {
            let mut piece = Vec::with_capacity(PIECE);
            let piece = match file.read_buf(&mut piece).await {
                Ok(0) => return,
                Ok(_) => Ok(piece.into()),
                Err(e) => Err(e),
            };
            if !matches!(tokio::time::timeout(PATIENCE, to.send(piece)).await, Ok(Ok(()))) {
                return;
            }
        }
    });
    let body = stream::unfold(from, |mut from| async { from.recv().await.map(|piece| (piece, from)) });
    let headers = [
        (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
        (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{name}\"")),
    ];
    (StatusCode::OK, headers, Body::from_stream(body)).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_known_parts_can_be_asked_for() {
        let ask =
            |pairs: &[(&str, &str)]| wanted(&Params::new(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string()))));
        assert_eq!(ask(&[("what", "home")]), Some(Download::Home));
        assert_eq!(ask(&[("what", "database"), ("name", "a_b")]), Some(Download::Database("a_b".into())));
        for bad in [&[][..], &[("what", "database")], &[("what", "home"), ("name", "x")], &[("what", "passwd")]] {
            assert_eq!(ask(bad), None);
        }
    }

    #[test]
    fn an_archive_is_asked_for_exactly() {
        let ask = |pairs: &[(&str, &str)]| {
            let op = archive(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())), "bob");
            op.map(|op| serde_json::to_value(op).unwrap()["send"].clone())
        };
        let own = ask(&[("id", "x"), ("skip", "home")]).unwrap();
        assert!(own["account"] == "bob" && own["skip"]["home"] == true && own["skip"]["databases"] == false, "{own}");
        // Whether “bob” may have another account is for the broker to say.
        assert_eq!(ask(&[("account", "eve"), ("id", "x")]).unwrap()["account"], "eve");
        for bad in [&[][..], &[("account", "eve")], &[("id", "x"), ("skip", "all")], &[("id", "x"), ("to", "y")]] {
            assert_eq!(ask(bad), None);
        }
    }

    #[test]
    fn a_mail_folder_is_asked_for_exactly() {
        let ask = |query: &str| {
            mail_folder(form_urlencoded::parse(query.as_bytes()).into_owned(), nodes::Direction::Back).is_some()
        };
        assert!(ask("server=a&host=b.example&account=bob&id=x"));
        for bad in ["", "server=a&host=b&account=bob", "server=a&host=b&account=bob&id=x&id=y", "a=b"] {
            assert!(!ask(bad) && !ask(&format!("server=a&host=b&account=bob&id=x&{bad}x=1")), "{bad}");
        }
    }

    #[tokio::test]
    async fn what_another_server_sends_is_passed_on() {
        let (mut from, to) = io::pipe().unwrap();
        let reader = std::thread::spawn(move || {
            let mut all = vec![];
            io::Read::read_to_end(&mut from, &mut all).unwrap();
            all.len()
        });
        assert!(receive(Body::from(vec![7; 300_000]), File::from(std::os::fd::OwnedFd::from(to))).await);
        assert_eq!(reader.join().unwrap(), 300_000);
        // Nobody reads any more.
        let (from, to) = io::pipe().unwrap();
        drop(from);
        assert!(!receive(Body::from(vec![7; 300_000]), File::from(std::os::fd::OwnedFd::from(to))).await);
    }

    #[tokio::test]
    async fn content_arrives_whole_under_a_plain_name() {
        let (from, mut to) = io::pipe().unwrap();
        let writer = std::thread::spawn(move || io::Write::write_all(&mut to, &[7; 300_000]).unwrap());
        let response = send("a\"b\r\nX: y.gz", File::from(std::os::fd::OwnedFd::from(from)));
        assert_eq!(response.headers()[header::CONTENT_DISPOSITION], "attachment; filename=\"a_b__X__y.gz\"");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert!(body.len() == 300_000 && body.iter().all(|b| *b == 7));
        writer.join().unwrap();
    }
}
