//! Files that customers send and fetch. They pass through in pieces, so their
//! size does not matter, and never lie on the disk of this service.

use crate::site::{Call, Caller, Site, pairs, place};
use axum::{
    body::Body,
    extract::{FromRequest, Multipart, Request, multipart::Field},
    http::{HeaderValue, Method, StatusCode, header, request::Parts},
    response::{IntoResponse, Response},
};
use panelkeel_api::Params;
use panelkeel_proto::files::{self, Reply, Work};
use panelkeel_proto::{Failure, Op, Outcome, Reply as AnyReply, encode, session::Service};
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

const UPLOAD: Call = Call::Uapi("Fileman", "upload_files");
/// How long a sender may be silent.
const STILL: Duration = Duration::from_secs(60);
const MOST_FILES: usize = 500;
const MOST_FIELDS: usize = 100;
const MOST_TEXT: usize = 64 * 1024;
/// Of a saved configuration. As a plain form it is up to three times as long.
const MOST_SAVED: usize = 128 * 1024;
const MOST_ANSWER: u64 = 1 << 20;

/// Images that a page may show. The others can hold scripts, so a browser saves them.
const SHOWN: &[&str] =
    &["image/avif", "image/bmp", "image/gif", "image/jpeg", "image/png", "image/webp", "image/x-icon"];

fn is_form(parts: &Parts) -> bool {
    let kind = parts.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default();
    kind.to_ascii_lowercase().starts_with("multipart/form-data")
}

/// Whether a request needs this module.
pub fn is_one(site: &Site, parts: &Parts) -> bool {
    let (_, place) = place(parts);
    site.service == Service::Customer
        && match place.as_slice() {
            ["execute", "Fileman", "upload_files"] => parts.method == Method::POST && is_form(parts),
            ["files", "download"] => parts.method == Method::GET,
            _ => false,
        }
}

/// The only server function that is documented with a file from the browser. It is a short text.
pub fn is_saved_configuration(site: &Site, parts: &Parts) -> bool {
    let (_, place) = place(parts);
    site.service == Service::Admin
        && parts.method == Method::POST
        && place.as_slice() == ["json-api", "restore_config_from_upload"]
        && is_form(parts)
}

/// The same request with the file as a plain parameter. Who asks is checked afterwards, as
/// always, so no more is read than of any other request.
pub async fn as_plain_form(mut parts: Parts, body: Body) -> Result<(Parts, Body), StatusCode> {
    let damaged = |_| StatusCode::BAD_REQUEST;
    let mut request = Request::from_parts(parts.clone(), body);
    axum::extract::DefaultBodyLimit::max(MOST_SAVED).apply(&mut request);
    let mut form = Multipart::from_request(request, &()).await.map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut fields: Vec<(String, String)> = vec![];
    let read = async {
        while let Some(field) = form.next_field().await.map_err(damaged)? {
            if fields.len() == MOST_FIELDS {
                return Err(StatusCode::BAD_REQUEST);
            }
            let name = field.name().unwrap_or_default().to_owned();
            let value = field.bytes().await.map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
            fields.push((name, String::from_utf8(value.into()).map_err(|_| StatusCode::BAD_REQUEST)?));
        }
        Ok(())
    };
    timeout(STILL, read).await.map_err(|_| StatusCode::REQUEST_TIMEOUT)??;
    let kind = HeaderValue::from_static("application/x-www-form-urlencoded");
    parts.headers.insert(header::CONTENT_TYPE, kind);
    parts.headers.remove(header::CONTENT_LENGTH);
    Ok((parts, Body::from(form_urlencoded::Serializer::new(String::new()).extend_pairs(fields).finish())))
}

pub async fn serve(site: Arc<Site>, parts: Parts, body: Body, ip: IpAddr, name: panelkeel_log::Context) -> Response {
    let (token, place) = place(&parts);
    let Some(caller) = site.caller(&parts.headers, token, ip) else { return UPLOAD.denied() };
    if place.first() == Some(&"files") {
        return download(&site, &parts, &caller).await.unwrap_or_else(|why| refuse(&why));
    }
    match upload(&site, parts, body, &caller).await {
        Ok(params) => {
            let run = move || {
                let _request = panelkeel_log::enter(name);
                // As documented: 200 also for a failure.
                site.run(&caller, &Params::new(params), UPLOAD)
            };
            let answer = tokio::task::spawn_blocking(run).await;
            answer.unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
        }
        Err(Failure::AccessDenied) => UPLOAD.denied(),
        Err(why) => UPLOAD.failure(&text(&why)).into_response(),
    }
}

fn text(why: &Failure) -> String {
    match why {
        Failure::Rejected(why) => why.clone(),
        Failure::AccessDenied | Failure::MissingPrivilege(_) => "Access denied".into(),
    }
}

fn refuse(why: &Failure) -> Response {
    let status = if *why == Failure::AccessDenied { StatusCode::FORBIDDEN } else { StatusCode::NOT_FOUND };
    (status, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], text(why)).into_response()
}

fn unavailable(e: io::Error) -> Failure {
    panelkeel_log::error!("a file transfer broke off: {e}");
    Failure::Rejected("The transfer broke off. Try again.".into())
}

fn unreadable<E: std::fmt::Display>(_: E) -> Failure {
    Failure::Rejected("The upload is damaged or was not complete.".into())
}

async fn answer(from: &mut (impl AsyncBufReadExt + Unpin)) -> Result<Reply, Failure> {
    let mut line = Vec::new();
    from.take(MOST_ANSWER).read_until(b'\n', &mut line).await.map_err(unavailable)?;
    match serde_json::from_slice::<Outcome>(&line).map_err(|e| unavailable(e.into()))?? {
        AnyReply::Files(reply) => Ok(reply),
        _ => Err(unavailable(io::ErrorKind::InvalidData.into())),
    }
}

/// A connection to the broker with its first answer.
async fn open(site: &Site, caller: &Caller, work: Work) -> Result<(BufReader<UnixStream>, Reply), Failure> {
    let op = Op::Files(files::Op { account: caller.user.clone(), work });
    let request = encode(&panelkeel_proto::Request { auth: caller.auth(), op }).map_err(unavailable)?;
    let mut stream = BufReader::new(UnixStream::connect(&site.socket).await.map_err(unavailable)?);
    stream.write_all(&request).await.map_err(unavailable)?;
    let first = answer(&mut stream).await?;
    Ok((stream, first))
}

/// Stores one file in the customer's home, under a name that the broker chooses.
///
/// `room` is how many bytes the whole request may still have.
async fn store(site: &Site, caller: &Caller, field: &mut Field<'_>, room: &mut u64) -> Result<String, Failure> {
    let (mut stream, _) = open(site, caller, Work::Receive).await?;
    while let Some(piece) = timeout(STILL, field.chunk()).await.map_err(unreadable)?.map_err(unreadable)? {
        // What came so far has no name, and is swept away like that of any upload that broke off.
        *room = room.checked_sub(piece.len() as u64).ok_or_else(|| {
            Failure::Rejected("This is more than the administrator of this server allows in one upload.".into())
        })?;
        if stream.write_all(&piece).await.is_err() {
            // The answer says why it does not want more.
            break;
        }
    }
    let _ = stream.shutdown().await;
    match answer(&mut stream).await? {
        Reply::Received { id, .. } => Ok(id),
        _ => Err(unavailable(io::ErrorKind::InvalidData.into())),
    }
}

/// Returns the parameters for `upload_files`, with what was stored.
async fn upload(site: &Arc<Site>, parts: Parts, body: Body, caller: &Caller) -> Result<Vec<(String, String)>, Failure> {
    // As documented: a file cannot be a parameter of the address.
    let own = |name: &str| !name.starts_with("file-");
    let query = pairs(parts.uri.query().unwrap_or_default().as_bytes());
    let mut params: Vec<_> = query.filter(|(name, _)| own(name)).collect();
    let mut request = Request::from_parts(parts, body);
    // Nothing is kept in memory, and the disk limit of the account applies.
    axum::extract::DefaultBodyLimit::disable().apply(&mut request);
    let mut form = Multipart::from_request(request, &()).await.map_err(unreadable)?;
    let (asking, ip) = (site.clone(), caller.ip);
    let most = tokio::task::spawn_blocking(move || asking.follows(ip).upload_mb).await.map_err(unreadable)?;
    let mut room = most.map_or(u64::MAX, |mb| mb << 20);
    let (mut files, mut fields) = (0, 0);
    let mut problem = None;
    while let Some(mut field) = timeout(STILL, form.next_field()).await.map_err(unreadable)?.map_err(unreadable)? {
        let Some(name) = field.file_name().map(str::to_owned) else {
            let name = field.name().unwrap_or_default().to_owned();
            let mut value = Vec::new();
            while let Some(piece) = timeout(STILL, field.chunk()).await.map_err(unreadable)?.map_err(unreadable)? {
                value.extend_from_slice(&piece);
                if value.len() > MOST_TEXT {
                    return Err(Failure::Rejected(format!("“{name}” is too long.")));
                }
            }
            fields += 1;
            if fields > MOST_FIELDS {
                return Err(Failure::Rejected("The form has too many fields.".into()));
            }
            if own(&name) {
                params.push((name, String::from_utf8_lossy(&value).into_owned()));
            }
            continue;
        };
        // What a browser sends for a field without a file.
        if name.is_empty() {
            continue;
        }
        if files == MOST_FILES {
            return Err(Failure::Rejected(format!("Send at most {MOST_FILES} files at once.")));
        }
        match store(site, caller, &mut field, &mut room).await {
            Ok(id) => params.push((format!("file-{files}"), format!("{id}/{name}"))),
            Err(Failure::AccessDenied) => return Err(Failure::AccessDenied),
            Err(why) => {
                // The rest is still read: a browser shows no answer that comes before the end.
                problem = Some(Failure::Rejected(format!("“{name}”: {}", text(&why))));
                break;
            }
        }
        files += 1;
    }
    match problem {
        None => Ok(params),
        Some(why) => {
            while let Ok(Ok(Some(_))) = timeout(STILL, form.next_field()).await {}
            Err(why)
        }
    }
}

/// `attachment`, with a name in any script.
fn disposition(name: &str) -> String {
    let coded: String = name
        .bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect();
    format!("attachment; filename*=UTF-8''{coded}")
}

async fn download(site: &Site, parts: &Parts, caller: &Caller) -> Result<Response, Failure> {
    let query = Params::new(pairs(parts.uri.query().unwrap_or_default().as_bytes()));
    let path = query.required("path").map_err(Failure::Rejected)?.to_owned();
    let (stream, first) = open(site, caller, Work::Send { path }).await?;
    let Reply::Entry(entry) = first else { return Err(unavailable(io::ErrorKind::InvalidData.into())) };
    let body = Body::from_stream(tokio_util::io::ReaderStream::with_capacity(stream.take(entry.size), 64 * 1024));
    let shown = query.get("show") == Some("1") && SHOWN.contains(&entry.mime.as_str());
    let mut response = Response::new(body);
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_LENGTH, entry.size.into());
    // The customer's file is a stranger to this address: it must not run or open anything here.
    let policy = "default-src 'none'; sandbox; frame-ancestors 'none'";
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(policy));
    let kind = if shown { entry.mime.as_str() } else { "application/octet-stream" };
    for (name, value) in [(header::CONTENT_TYPE, kind), (header::CONTENT_DISPOSITION, &disposition(&entry.name))] {
        if name == header::CONTENT_TYPE || !shown {
            headers.insert(name, HeaderValue::from_str(value).map_err(unreadable)?);
        }
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_cannot_add_to_the_header() {
        assert_eq!(disposition("a b\r\nX: \"y.txt"), "attachment; filename*=UTF-8''a%20b%0D%0AX%3A%20%22y.txt");
        assert_eq!(disposition("αρχείο"), "attachment; filename*=UTF-8''%CE%B1%CF%81%CF%87%CE%B5%CE%AF%CE%BF");
    }
}
