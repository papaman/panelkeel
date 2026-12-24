//! `Fileman`: the customer's files. A program that runs as the customer does
//! the work, so everything here is about parameters and answers.

use crate::charset::{self, Charset};
use crate::mail::human;
use crate::{Ctx, Handled, Handler, Stop, api2, unexpected};
use panelkeel_proto::files::{Archive, Content, Entry, Kind, Op, Reply, View, Work};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("autocompletedir", complete),
    ("compress_files", compress),
    ("copy_file", |c| moved(c, |from, to| Work::Copy { from, to })),
    ("delete_file", |c| Ok(json!({ "path": path(c, Work::Delete { path: required(c, "path")? })? }))),
    ("delete_from_trash", |c| trashed(c, Work::DeleteTrashed { path: required(c, "path")? })),
    ("empty_trash", empty_trash),
    ("extract_file", extract),
    ("get_file_content", content),
    ("get_file_information", information),
    ("getabsdir", absolute),
    ("getdiskinfo", |c| Ok(json!([disk(c)?]))),
    ("getedittype", edit_type),
    ("list_files", list),
    ("mkdir", make_dir),
    ("mkfile", make_file),
    ("move_file", |c| moved(c, |from, to| Work::Move { from, to, same_dir: false })),
    ("rename_file", |c| moved(c, |from, to| Work::Move { from, to, same_dir: true })),
    ("restore_from_trash", |c| trashed(c, Work::Restore { path: required(c, "path")? })),
    ("save_file_content", save),
    ("search", |c| search(c, true)),
    ("set_permissions", permissions),
    ("transcode", transcode),
    ("trash_file", |c| trashed(c, Work::Trash { path: required(c, "path")? })),
    ("upload_files", upload),
    ("view_file", view),
];

pub const API2: &[(&str, api2::Handler)] = &[
    ("autocompletedir", |c| {
        let path = match c.params.text("path") {
            Some(path) => path.to_owned(),
            // Documented: the home directory, so what is in it.
            None => format!("{}/", home(c)?),
        };
        let folders = c.params.flag("dirsonly")? == Some(true);
        let found = entries(c, Work::Complete { path, all: true })?;
        let shown = found.into_iter().filter(|e| !folders || e.kind == Kind::Dir);
        Ok(shown.map(|e| json!({ "file": e.name })).collect())
    }),
    ("fileop", operation),
    ("getabsdir", |c| api2::all(absolute(c))),
    ("getdiskinfo", |c| Ok(vec![disk(c)?])),
    ("getdir", |c| {
        // The account has no other folder that this function could remember.
        let dir = match c.params.text("dir") {
            Some(dir) => path(c, Work::Resolve { path: dir.into() })?,
            None => home(c)?,
        };
        Ok(vec![json!({ "dir": in_address(&dir) })])
    }),
    ("getedittype", |c| api2::all(edit_type(c))),
    ("getpath", path_parts),
    ("listfiles", list_old),
    ("mkdir", |c| api2::all(make_dir(c))),
    ("mkfile", |c| api2::all(make_file(c))),
    ("savefile", |c| {
        let charset = c.params.text("charset").unwrap_or("utf-8");
        let bytes = Charset::named(charset)?.encode(c.params.get("content").unwrap_or_default())?;
        let work = Work::Save { dir: required(c, "path")?, file: required(c, "filename")?, content: Content(bytes) };
        Ok(vec![json!({ "path": path(c, work)?, "charset": charset })])
    }),
    ("search", |c| api2::all(search(c, false))),
    ("statfiles", some_files),
    // Its published answer has no content either.
    ("viewfile", some_files),
];

pub(crate) fn work(c: &Ctx, work: Work) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Files(Op { account: c.user.into(), work }))? {
        panelkeel_proto::Reply::Files(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn required(c: &Ctx, name: &str) -> Result<String, String> {
    c.params.required(name).map(Into::into)
}

fn text(c: &Ctx, name: &str) -> String {
    c.params.get(name).unwrap_or_default().into()
}

fn path(c: &Ctx, what: Work) -> Result<String, Stop> {
    match work(c, what)? {
        Reply::Path(path) => Ok(path),
        _ => Err(unexpected()),
    }
}

fn entry(c: &Ctx, what: Work) -> Result<Entry, Stop> {
    match work(c, what)? {
        Reply::Entry(entry) => Ok(*entry),
        _ => Err(unexpected()),
    }
}

/// The entries, and the folder that holds them.
pub(crate) fn entries(c: &Ctx, what: Work) -> Result<Vec<Entry>, Stop> {
    let Reply::Entries { entries, cut, .. } = work(c, what)? else { return Err(unexpected()) };
    if let Some(why) = cut {
        c.warn(why);
    }
    Ok(entries)
}

fn moved(c: &Ctx, what: impl FnOnce(String, String) -> Work) -> Handled {
    match work(c, what(required(c, "source")?, required(c, "destination")?))? {
        Reply::Moved { from, to } => Ok(json!({ "src": from, "dest": to })),
        _ => Err(unexpected()),
    }
}

fn trashed(c: &Ctx, what: Work) -> Handled {
    match work(c, what)? {
        Reply::Trashed { path, leaf } => Ok(json!({ "path": path, "trash_leaf": leaf })),
        _ => Err(unexpected()),
    }
}

fn empty_trash(c: &Ctx) -> Handled {
    let older_than = match c.params.text("older_than") {
        None => 0,
        Some(n) => n.parse().map_err(|_| "“older_than” must be a number of days.".to_owned())?,
    };
    match work(c, Work::EmptyTrash { older_than })? {
        Reply::Left(left) if left.is_empty() => Ok(json!({})),
        Reply::Left(left) => Err(format!("Some items stay in the trash: {}", left.join(" ")).into()),
        _ => Err(unexpected()),
    }
}

fn joined(e: &Entry) -> String {
    if e.name.is_empty() { e.dir.clone() } else { format!("{}/{}", e.dir, e.name) }
}

/// The name of a type, which is also the name of its picture.
fn mime_name(e: &Entry) -> String {
    // The published example. The names of other folders are undocumented.
    if e.kind == Kind::Dir && e.name == "public_html" { "publichtml".into() } else { e.mime.replace('/', "-") }
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::File => "file",
        Kind::Dir => "dir",
        Kind::Link => "link",
        Kind::Char => "char",
        Kind::Block => "block",
        Kind::Fifo => "fifo",
        Kind::Socket => "socket",
    }
}

/// Digits that look like the octal permissions, as the documentation wants them.
fn nice_mode(mode: u32) -> u32 {
    format!("{:o}", mode & 0o7777).parse().unwrap_or_default()
}

struct Extras {
    leaves: bool,
    mime: bool,
    permissions: bool,
}

impl Extras {
    fn new(c: &Ctx) -> Result<Self, String> {
        let flag = |name| c.params.flag(name).map(Option::unwrap_or_default);
        Ok(Self {
            leaves: flag("check_for_leaf_directories")?,
            mime: flag("include_mime")?,
            permissions: flag("include_permissions")?,
        })
    }

    fn row(&self, e: &Entry, home: &str) -> Map<String, Value> {
        let row = json!({
            "absdir": home, "ctime": e.ctime, "exists": 1, "file": e.name, "fullpath": joined(e), "gid": e.gid,
            "humansize": human(e.size, " "), "mode": e.mode.to_string(), "mtime": e.mtime,
            "nicemode": nice_mode(e.mode), "path": e.dir, "size": e.size, "type": kind_name(e.kind), "uid": e.uid,
        });
        let Value::Object(mut row) = row else { return Map::new() };
        if self.leaves {
            row.insert("isleaf".into(), json!(e.has_folders as u8));
        }
        if self.mime {
            for (name, value) in [("mimename", mime_name(e)), ("mimetype", e.mime.clone())] {
                row.insert(name.into(), json!(value));
                row.insert(format!("raw{name}"), json!(value));
            }
        }
        if self.permissions {
            row.insert("read".into(), json!(e.readable as u8));
            row.insert("write".into(), json!(e.writable as u8));
        }
        row
    }
}

pub(crate) fn home(c: &Ctx) -> Result<String, Stop> {
    path(c, Work::Resolve { path: "/".into() })
}

fn list(c: &Ctx) -> Handled {
    let mut extras = Extras::new(c)?;
    let split = |name: &str, at: &[char]| -> Vec<String> {
        let all = c.params.list(name);
        all.iter().flat_map(|v| v.split(at)).map(|v| v.trim().to_owned()).filter(|v| !v.is_empty()).collect()
    };
    let (names, raw) = (split("mime_types", &['|', ',']), split("raw_mime_types", &['|', ',']));
    extras.mime |= !names.is_empty() || !raw.is_empty();
    let types = split("types", &['|', ',']);
    let hidden = c.params.flag("show_hidden")? == Some(true);
    let mut only = split("only_these_files", &[',']);
    let limited = c.params.flag("limit_to_list")? == Some(true);
    if limited {
        // `filepath-NAME`. What its value means is undocumented, so both count.
        for (key, value) in c.params.pairs() {
            if let Some(name) = key.strip_prefix("filepath-") {
                only.extend([name.to_owned(), value.rsplit('/').next().unwrap_or_default().to_owned()]);
            }
        }
    }
    let wanted = |e: &Entry| {
        (hidden || !e.name.starts_with('.'))
            && (types.is_empty() || types.iter().any(|t| t == kind_name(e.kind)))
            && (names.is_empty() || names.contains(&mime_name(e)))
            && (raw.is_empty() || raw.contains(&e.mime))
            && (!limited && only.is_empty() || only.contains(&e.name))
    };
    let home = home(c)?;
    let all = entries(c, Work::List { dir: required(c, "dir")?, leaves: extras.leaves })?;
    let mut rows = (Vec::new(), Vec::new());
    for e in all.iter().filter(|e| wanted(e)) {
        let mut row = extras.row(e, &home);
        // Such a record would be the folder above, which is not listed here.
        row.insert("isparent".into(), json!(0));
        if e.kind == Kind::Dir { rows.0.push(row) } else { rows.1.push(row) }
    }
    Ok(json!({ "dirs": rows.0, "files": rows.1 }))
}

fn information(c: &Ctx) -> Handled {
    let extras = Extras::new(c)?;
    if c.params.text("show_hidden").is_some() {
        c.warn("“show_hidden” had no effect: the function returns the path that you named, hidden or not.");
    }
    let found = entry(c, Work::Info { path: required(c, "path")?, leaves: extras.leaves })?;
    Ok(extras.row(&found, &home(c)?).into())
}

fn complete(c: &Ctx) -> Handled {
    let flag = |name, default| c.params.flag(name).map(|f| f.unwrap_or(default));
    let (folders, html) = (flag("dirsonly", false)?, flag("html", true)?);
    let all = entries(c, Work::Complete { path: required(c, "path")?, all: flag("list_all", true)? })?;
    let shown = all.into_iter().filter(|e| !folders || e.kind == Kind::Dir);
    let coded = |name: String| {
        if !html {
            return name;
        }
        let pairs = [('&', "&amp;"), ('<', "&lt;"), ('>', "&gt;"), ('"', "&quot;"), ('\'', "&#39;")];
        pairs.iter().fold(name, |n, (from, to)| n.replace(*from, to))
    };
    Ok(shown.map(|e| json!({ "file": coded(e.name) })).collect())
}

/// A relative path begins at the home directory here, where the documentation
/// takes a folder of the server.
fn absolute(c: &Ctx) -> Handled {
    let dir = text(c, "dir");
    let found = match path(c, Work::Resolve { path: dir.clone() }) {
        Err(Stop::Message(_)) => dir,
        found => found?,
    };
    Ok(json!([{ "absdir": found }]))
}

/// What the account uses and may still use. Every size is a text with two decimals.
fn disk(c: &Ctx) -> Handled {
    let (bytes, files, limit) = crate::quota::usage(c)?;
    let limit = (limit > 0).then(|| limit.saturating_mul(1 << 20));
    let remain = limit.map(|l| l.saturating_sub(bytes));
    const NO_LIMIT: u64 = 99_999_999_999_999;
    let mut all = Map::new();
    let sizes = [
        // The documented value where the server sets no limit.
        ("file_upload_max_bytes", Some(NO_LIMIT)),
        // Nothing is kept back here.
        ("file_upload_must_leave_bytes", Some(0)),
        ("file_upload_remain", remain),
        ("spacelimit", limit),
        ("spaceremain", remain),
        ("spaceused", Some(bytes)),
    ];
    let counts = [("fileslimit", None), ("filesremain", None), ("filesused", Some(files))];
    let sizes = sizes.map(|(name, value)| (name, value, value.map(|v| json!(format!("{v}.00")))));
    let counts = counts.map(|(name, value)| (name, value, value.map(|v| json!(v))));
    for (name, value, shown) in sizes.into_iter().chain(counts) {
        all.insert(name.into(), shown.unwrap_or(json!("∞")));
        all.insert(format!("{name}_humansize"), json!(value.map_or("∞".into(), |v| human(v, "\u{a0}"))));
    }
    Ok(all.into())
}

/// For the functions that take up to three octal digits.
fn short_mode(c: &Ctx) -> Result<Option<u32>, String> {
    let Some(text) = c.params.text("permissions") else { return Ok(None) };
    let digits = text.trim_start_matches('0');
    let mode = if digits.is_empty() { Ok(0) } else { u32::from_str_radix(digits, 8) };
    match mode {
        Ok(mode) if digits.len() <= 3 && text.bytes().all(|b| b.is_ascii_digit()) => Ok(Some(mode)),
        _ => Err(format!("Invalid permissions string: {text}")),
    }
}

fn full_mode(text: &str) -> Result<u32, String> {
    let good = (3..=4).contains(&text.len()) && text.bytes().all(|b| (b'0'..=b'7').contains(&b));
    u32::from_str_radix(text, 8)
        .ok()
        .filter(|_| good)
        .ok_or_else(|| "“permissions” must be three or four octal digits, such as 0644.".into())
}

fn made(c: &Ctx, what: &str, work: Work) -> Handled {
    let (Work::MakeDir { dir, name, .. } | Work::MakeFile { dir, name, .. }) = &work else {
        return Err(unexpected());
    };
    let start = format!("Could not create {what} \"{name}\" in {}: ", if dir.is_empty() { "/" } else { dir });
    let nameless = name.is_empty() || name.contains('/');
    match entry(c, work) {
        Ok(e) => Ok(json!([{ "name": e.name, "path": e.dir, "permissions": format!("{:04o}", e.mode & 0o7777) }])),
        Err(Stop::Message(why)) if !nameless => Err(format!("{start}{why}").into()),
        Err(other) => Err(other),
    }
}

fn make_dir(c: &Ctx) -> Handled {
    made(c, "directory", Work::MakeDir { dir: text(c, "path"), name: text(c, "name"), mode: short_mode(c)? })
}

/// The documented names. The texts are ours.
const TEMPLATES: &[(&str, &str)] = &[
    (
        "HTML Document",
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n  <meta charset=\"utf-8\">\n  \
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <title></title>\n</head>\n\
         <body>\n\n</body>\n</html>\n",
    ),
    ("Perl Script", "#!/usr/bin/perl\nuse strict;\nuse warnings;\n\n"),
    ("Shell Script", "#!/bin/sh\n\n"),
    ("Text Document", ""),
];

fn make_file(c: &Ctx) -> Handled {
    let content = match c.params.text("template") {
        None => "",
        Some(t) => match TEMPLATES.iter().find(|(name, _)| *name == t) {
            Some((_, text)) => text,
            None => return Err(format!("There is no file template named “{t}”.").into()),
        },
    };
    let content = Content(content.into());
    made(c, "file", Work::MakeFile { dir: text(c, "path"), name: text(c, "name"), mode: short_mode(c)?, content })
}

fn permissions(c: &Ctx) -> Handled {
    let mode = full_mode(c.params.required("permissions")?)?;
    let path = path(c, Work::Permissions { path: required(c, "path")?, mode })?;
    Ok(json!({ "path": path, "permissions": format!("{mode:04o}") }))
}

fn archive_kind(name: &str) -> Result<Archive, String> {
    Ok(match name {
        "zip" => Archive::Zip,
        "tar" => Archive::Tar,
        "tar.gz" | "tgz" => Archive::TarGz,
        "tar.bz2" | "tbz" => Archive::TarBz2,
        "gz" => Archive::Gz,
        "bz2" => Archive::Bz2,
        _ => return Err("The type must be zip, tar, tar.gz, tgz, tar.bz2, tbz, gz or bz2.".into()),
    })
}

fn compress(c: &Ctx) -> Handled {
    let kind = required(c, "type")?;
    let sources = c.params.list("source");
    if sources.is_empty() {
        c.params.required("source")?;
    }
    let what = Work::Compress { sources, to: required(c, "destination")?, kind: archive_kind(&kind)? };
    match work(c, what)? {
        Reply::Archive { path, sources, output } => {
            Ok(json!({ "archive": path, "output": output, "sources": sources, "type": kind }))
        }
        _ => Err(unexpected()),
    }
}

fn extract(c: &Ctx) -> Handled {
    let from = required(c, "source")?;
    let utf8_names = match c.params.text("ignore_unicode_names") {
        None | Some("1") => false,
        Some("0") => true,
        Some(_) => return Err("“ignore_unicode_names” must be 0 or 1.".into()),
    };
    match work(c, Work::Extract { from, to: required(c, "destination")?, utf8_names })? {
        Reply::Archive { path, sources, output } => {
            Ok(json!({ "destination": path, "output": output, "source": sources.first() }))
        }
        _ => Err(unexpected()),
    }
}

/// Answers are JSON, which holds only UTF-8.
fn output_charset(wanted: Option<&str>) -> Result<&str, String> {
    match wanted.unwrap_or("_LOCALE_") {
        "_LOCALE_" => Ok("UTF-8"),
        w if w.eq_ignore_ascii_case("utf-8") || w.eq_ignore_ascii_case("us-ascii") => Ok(w),
        _ => Err("“to_charset” must be UTF-8 or US-ASCII, because the answer is JSON.".into()),
    }
}

fn content(c: &Ctx) -> Handled {
    let to = output_charset(c.params.text("to_charset"))?;
    let from = c.params.text("from_charset").unwrap_or("_DETECT_");
    let update = c.params.flag("update_html_document_encoding")?.unwrap_or(true);
    let read = Work::Read { dir: required(c, "dir")?, file: required(c, "file")? };
    let Reply::Content { entry, content } = work(c, read)? else { return Err(unexpected()) };
    let detected = if from == "_DETECT_" { charset::detect(&content.0) } else { from.to_owned() };
    let mut text = Charset::named(&detected)?.decode(&content.0);
    if to.eq_ignore_ascii_case("us-ascii") && !text.is_ascii() {
        return Err("The file has characters that US-ASCII does not have. Use UTF-8.".into());
    }
    if update && entry.mime == "text/html" {
        text = charset::set_in_html(&text, to);
    }
    Ok(json!({
        "content": text, "dir": entry.dir, "filename": entry.name, "path": joined(&entry),
        // Both names are documented.
        "from_char": detected, "from_charset": detected, "to_char": to, "to_charset": to,
    }))
}

fn save(c: &Ctx) -> Handled {
    let from = c.params.text("from_charset").unwrap_or("UTF-8");
    let mut to = c.params.text("to_charset").unwrap_or("UTF-8");
    let text = charset::received(c.params.get("content").unwrap_or_default(), from)?;
    let bytes = match Charset::named(to).and_then(|t| t.encode(text)) {
        Ok(bytes) => bytes,
        Err(why) if c.params.flag("fallback")?.unwrap_or(true) => {
            c.warn(format!("{why} The file was saved in UTF-8."));
            to = "UTF-8";
            text.as_bytes().to_vec()
        }
        Err(why) => return Err(why.into()),
    };
    let work = Work::Save { dir: self::text(c, "dir"), file: required(c, "file")?, content: Content(bytes) };
    Ok(json!({ "from_charset": from, "path": path(c, work)?, "to_charset": to }))
}

/// The answer holds the characters. In JSON they are UTF-8, whatever the
/// character set, as the documentation says for `get_file_content`.
fn transcode(c: &Ctx) -> Handled {
    let from = c.params.text("from_charset").unwrap_or("UTF-8");
    let to = c.params.text("to_charset").unwrap_or("UTF-8");
    let text = charset::received(c.params.required("content")?, from)?;
    let charset = Charset::named(to)?;
    let flag = |name| c.params.flag(name).map(Option::unwrap_or_default);
    let (discard, replace) = (flag("discard_illegal")?, flag("transliterate")?);
    let mut out = String::new();
    for letter in text.chars() {
        match charset.encode(letter.encode_utf8(&mut [0; 4])) {
            Ok(_) => out.push(letter),
            Err(_) if discard => {}
            // Similar letters are not looked for.
            Err(_) if replace => out.push('?'),
            Err(why) => return Err(why.into()),
        }
    }
    Ok(json!({ "charset": to, "content": out }))
}

fn search(c: &Ctx, newer: bool) -> Handled {
    let mime = c.params.flag("mimeinfo")?.unwrap_or(true);
    // API 2 has another default.
    let deep = c.params.flag("recursive")?.unwrap_or(newer);
    let pattern = c.params.text("regex").filter(|r| *r != "0").unwrap_or_default().to_owned();
    let found = entries(c, Work::Search { dir: text(c, "dir"), pattern, deep })?;
    let attributes: Vec<&str> = c.params.text("attributes").unwrap_or_default().split('|').collect();
    let row = |e: Entry| {
        let mut row = Map::new();
        row.insert("file".into(), json!(joined(&e)));
        if mime {
            row.insert("mimeinfo".into(), json!(mime_name(&e)));
        }
        for name in &attributes {
            let value = match *name {
                "size" => json!(e.size),
                "atime" => json!(e.atime),
                "mtime" => json!(e.mtime),
                "ctime" => json!(e.ctime),
                "user" => json!(e.user),
                "group" => json!(e.group),
                "usage" => json!(e.used),
                "type" => json!(kind_name(e.kind)),
                "mode" => json!(e.mode & 0o7777),
                // Documented: other names are ignored.
                _ => continue,
            };
            row.insert((*name).into(), value);
        }
        Value::Object(row)
    };
    Ok(found.into_iter().map(row).collect())
}

fn view(c: &Ctx) -> Handled {
    let what = Work::View { dir: text(c, "dir"), file: required(c, "file")? };
    let Reply::View { entry, view, description, content, warning } = work(c, what)? else {
        return Err(unexpected());
    };
    if let Some(warning) = warning {
        c.warn(warning);
    }
    let view = match view {
        View::Listing => "listing",
        View::Image => "image",
        View::Text => "text",
        View::Embed => "embed",
    };
    Ok(json!({
        "content": content, "description": description, "dir": entry.dir, "file": entry.name,
        "mimename": mime_name(&entry), "mimetype": entry.mime, "path": joined(&entry), "view": view,
    }))
}

/// The name of the colours for an editor. The documentation names the result
/// but not every ending, so these are the usual ones.
fn edit_type(c: &Ctx) -> Handled {
    let look = Work::Look { dir: text(c, "dir"), file: text(c, "file") };
    let (name, head) = match work(c, look) {
        Ok(Reply::Content { entry, content }) => (entry.name, content.0),
        // Documented: this function does not fail once the access checks pass.
        Err(Stop::Denied) => return Err(Stop::Denied),
        _ => (String::new(), Vec::new()),
    };
    let old = c.params.text("editor") == Some("editarea");
    let script = String::from_utf8_lossy(&head[..head.len().min(100)]).into_owned();
    let ending = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    // For Ace, then for EditArea.
    let (ace, area) = match ending.as_str() {
        "php" | "phtml" | "inc" => ("php", "php"),
        "html" | "htm" | "tpl" => ("html", "html"),
        "js" | "mjs" | "json" => ("javascript", "js"),
        "css" => ("css", "css"),
        "pl" | "pm" | "cgi" => ("perl", "perl"),
        "sql" => ("sql", "sql"),
        "rb" => ("ruby", "ruby"),
        "py" => ("generic", "python"),
        "java" => ("java", ""),
        "cs" => ("csharp", ""),
        "asp" | "aspx" => ("asp", ""),
        "vb" | "vbs" => ("vbscript", "vb"),
        "xml" => ("generic", "xml"),
        "c" | "h" => ("generic", "c"),
        "cpp" => ("generic", "cpp"),
        "txt" | "log" | "md" => ("text", ""),
        _ if script.starts_with("<?php") => ("php", "php"),
        _ if script.starts_with("#!") && script.contains("perl") => ("perl", "perl"),
        _ if script.starts_with("#!") && script.contains("php") => ("php", "php"),
        _ => ("generic", ""),
    };
    Ok(json!([{ "type": if old { area } else { ace } }]))
}

/// `photo.png` becomes `photo-2.png`.
fn numbered(name: &str, number: usize) -> String {
    match name.rsplit_once('.').filter(|(start, _)| !start.is_empty()) {
        Some((start, ending)) => format!("{start}-{number}.{ending}"),
        None => format!("{name}-{number}"),
    }
}

/// The web service stored the files before this call. It puts `ID/NAME` in
/// `file-N`: what the broker called the file, and the name it should get.
fn upload(c: &Ctx) -> Handled {
    let mode = c.params.text("permissions").map(full_mode).transpose();
    let mode = mode.map_err(|_| "“permissions” must be octal digits, such as 0644.".to_owned())?;
    let overwrite = c.params.flag("overwrite")?.unwrap_or(false);
    let with_disk = c.params.flag("get_disk_info")?.unwrap_or(false);
    let waiting: Vec<(&str, &str)> = (0..).map_while(|n| c.params.get(&format!("file-{n}"))?.split_once('/')).collect();
    if waiting.is_empty() {
        return Err("Send at least one file, as a part of a “multipart/form-data” request.".into());
    }
    let mut seen: HashMap<&str, usize> = HashMap::new();
    let mut uploads = Vec::new();
    let mut succeeded = 0;
    for (id, name) in &waiting {
        let count = seen.entry(name).or_default();
        *count += 1;
        let name = if *count > 1 { numbered(name, *count) } else { (*name).to_owned() };
        let place = Work::Place { id: (*id).into(), dir: text(c, "dir"), name: name.clone(), mode, overwrite };
        let (status, size, reason) = match entry(c, place) {
            Ok(e) => (1, Some(e.size), format!("Upload of “{name}” succeeded.")),
            Err(Stop::Message(why)) => (0, None, why),
            Err(denied) => return Err(denied),
        };
        succeeded += status;
        uploads.push(json!({ "file": name, "reason": reason, "size": size, "status": status, "warnings": [] }));
    }
    let mut data = json!({
        "failed": waiting.len() - succeeded, "succeeded": succeeded, "uploads": uploads,
        // The permissions are set before the file gets its place, so they cannot fail alone.
        "warned": 0,
    });
    if with_disk {
        data["diskinfo"] = disk(c)?;
    }
    Ok(data)
}

/// Decodes `%2F` and the like once more, for callers that encode twice.
fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let digits = bytes.get(at + 1..at + 3).and_then(|d| std::str::from_utf8(d).ok());
        match digits.and_then(|d| u8::from_str_radix(d, 16).ok()).filter(|_| bytes[at] == b'%') {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// With `%2f` and the like, as the documentation shows it.
fn in_address(text: &str) -> String {
    let coded = |b: u8| match b {
        b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => char::from(b).to_string(),
        _ => format!("%{b:02x}"),
    };
    text.bytes().map(coded).collect()
}

fn path_parts(c: &Ctx) -> api2::Rows {
    let (home, dir) = (home(c)?, path(c, Work::Resolve { path: required(c, "dir")? })?);
    let mut address = String::from("/");
    let parts = dir.strip_prefix(&home).unwrap_or(&dir).split('/').filter(|p| !p.is_empty()).map(|part| {
        address += &format!("{part}/");
        json!({ "dirpart": part, "dirurl": address })
    });
    let parts: Vec<Value> = parts.collect();
    Ok(vec![json!({ "dir": dir, "dirparts": parts })])
}

/// Documented: the two lists are beside “data”, and not in it.
fn list_old(c: &Ctx) -> api2::Rows {
    let flag = |name| c.params.flag(name).map(Option::unwrap_or_default);
    let extras = Extras { leaves: flag("checkleaf")?, mime: flag("needmime")?, permissions: false };
    let (hidden, only) = (flag("showdotfiles")?, flag("filelist")?);
    let types: Vec<&str> = c.params.text("types").map(|t| t.split('|').collect()).unwrap_or_default();
    // What the value means is undocumented, so both the name and the value count.
    let given = c.params.pairs().filter_map(|(k, v)| Some([k.strip_prefix("filepath-")?, v.rsplit('/').next()?]));
    let names: Vec<&str> = given.flatten().collect();
    let home = home(c)?;
    let (mut dirs, mut files) = (vec![], vec![]);
    for e in entries(c, Work::List { dir: text(c, "dir"), leaves: extras.leaves })? {
        let wanted = (hidden || !e.name.starts_with('.'))
            && (types.is_empty() || types.contains(&kind_name(e.kind)))
            && (!only || names.contains(&e.name.as_str()));
        if !wanted {
            continue;
        }
        let mut row = extras.row(&e, &home);
        if extras.leaves {
            // Documented for this one: 1 when there are no folders inside.
            row.insert("isleaf".into(), json!(!e.has_folders as u8));
        }
        if e.kind == Kind::Dir { dirs.push(row) } else { files.push(row) }
    }
    c.metadata.borrow_mut().extend([("dirs".into(), json!(dirs)), ("files".into(), json!(files))]);
    Ok(vec![])
}

fn some_files(c: &Ctx) -> api2::Rows {
    let names = required(c, "files")?;
    let dir = path(c, Work::Resolve { path: text(c, "dir") })?;
    let found: HashMap<String, Entry> =
        entries(c, Work::List { dir: dir.clone(), leaves: false })?.into_iter().map(|e| (e.name.clone(), e)).collect();
    let row = |name: &str| {
        let Some(e) = found.get(name) else {
            // Undocumented: the fields of a file that is not there.
            return json!({ "absdir": dir, "exists": 0, "file": name, "fullpath": format!("{dir}/{name}"), "path": dir });
        };
        json!({
            "absdir": e.dir, "ctime": e.ctime, "exists": 1, "file": e.name, "fullpath": joined(e), "gid": e.gid,
            "group": e.group, "humansize": human(e.size, " "), "mimeinfo": e.mime, "mimename": mime_name(e),
            "mode": e.mode, "mtime": e.mtime, "nicemode": format!("{:04o}", e.mode & 0o7777), "path": e.dir,
            "rawmimename": e.mime.replace('/', "-"), "rawmimetype": e.mime, "size": e.size, "type": kind_name(e.kind),
            "uid": e.uid, "user": e.user,
        })
    };
    Ok(names.split('|').filter(|n| !n.is_empty()).map(row).collect())
}

/// API 2's one function for everything. One row for each file.
fn operation(c: &Ctx) -> Result<Vec<Value>, Stop> {
    let twice = c.params.flag("doubledecode")?.unwrap_or(false);
    let list = |name: &str| -> Vec<String> {
        let all = c.params.text(name).unwrap_or_default().split(',').filter(|v| !v.is_empty());
        all.map(|v| if twice { decoded(v) } else { v.to_owned() }).collect()
    };
    c.params.required("sourcefiles")?;
    let (sources, targets) = (list("sourcefiles"), list("destfiles"));
    let op = c.params.required("op")?;
    let metadata = c.params.text("metadata");
    let needs_target = ["copy", "move", "rename", "link", "extract", "compress"].contains(&op);
    if needs_target && targets.len() != 1 && targets.len() != sources.len() {
        return Err("Name one destination, or one for each file.".into());
    }
    if op == "compress" {
        let to = targets.first().cloned().unwrap_or_default();
        let kind = archive_kind(metadata.ok_or("“metadata” must be the type of the archive.")?)?;
        let what = Work::Compress { sources, to, kind };
        let Reply::Archive { path, sources, output } = work(c, what)? else { return Err(unexpected()) };
        return Ok(sources.iter().map(|s| json!({ "src": s, "dest": path, "output": output, "result": 1 })).collect());
    }
    let mode = match op {
        "chmod" => full_mode(metadata.ok_or("“metadata” must be the permissions.")?)?,
        _ => 0,
    };
    let mut rows = Vec::new();
    for (n, from) in sources.into_iter().enumerate() {
        let to = targets.get(n).or(targets.first()).cloned().unwrap_or_default();
        let shown = json!({ "src": from, "dest": to });
        let what = match op {
            "copy" => Work::Copy { from, to },
            "move" => Work::Move { from, to, same_dir: false },
            "rename" => Work::Move { from, to, same_dir: true },
            "chmod" => Work::Permissions { path: from, mode },
            "extract" => Work::Extract { from, to, utf8_names: false },
            "link" => Work::Link { target: from, path: to },
            "unlink" => Work::Delete { path: from },
            "trash" => Work::Trash { path: from },
            "restorefile" => Work::Restore { path: from },
            _ => return Err("This operation is unknown.".into()),
        };
        rows.push(match work(c, what) {
            Ok(Reply::Moved { from, to }) => json!({ "src": from, "dest": to, "result": 1 }),
            Ok(Reply::Path(path)) => json!({ "src": path, "dest": to_text(&shown), "result": 1 }),
            Ok(Reply::Trashed { path, leaf }) => json!({ "src": path, "dest": leaf, "result": 1 }),
            Ok(Reply::Archive { path, sources, output }) => {
                json!({ "src": sources.first(), "dest": path, "output": output, "result": 1 })
            }
            Ok(_) => return Err(unexpected()),
            Err(Stop::Message(why)) => {
                json!({ "src": shown["src"], "dest": shown["dest"], "err": why, "reason": why, "result": 0 })
            }
            Err(denied) => return Err(denied),
        });
    }
    Ok(rows)
}

fn to_text(row: &Value) -> &str {
    row["dest"].as_str().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_numbered_and_decoded() {
        assert_eq!(numbered("example.png", 2), "example-2.png");
        assert_eq!(numbered("README", 3), "README-3");
        assert_eq!(numbered(".env", 2), ".env-2");
        assert_eq!(decoded("a%2Fb%20c%zz%"), "a/b c%zz%");
        assert_eq!(decoded("%ce%b1α"), "αα");
        assert_eq!(in_address("/home/a b/é.x"), "%2fhome%2fa%20b%2f%c3%a9.x");
    }
}
