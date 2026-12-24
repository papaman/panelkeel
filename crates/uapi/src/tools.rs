//! Smaller work on files: UAPI `DiskUsage`, `Encoding`, `ExtractInfo`,
//! `FSTest`, `ImageManager`, `Passwd`, `Trash`, `DirectoryProtection`, and the
//! file types and handlers of `Mime`.

use crate::charset::{self, Charset};
use crate::fileman::{home, work as file_work};
use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::files::tools::{Extraction, FileType, FolderSize, Reply, Work};
use panelkeel_proto::files::{self, Reply as Files};
use panelkeel_proto::{Op, Reply as AnyReply, db, leech, pg, web};
use serde_json::{Value, json};

pub const DISK_USAGE: &[(&str, Handler)] =
    &[("fetchdiskusage", |c| Ok(json!([sizes(c)?]))), ("fetchdiskusagewithextras", with_extras)];
pub const ENCODING: &[(&str, Handler)] = &[("guess_file", guess_file), ("guess_file_opts", guess_options)];
pub const EXTRACT_INFO: &[(&str, Handler)] = &[
    ("finish", |c| tool(c, Work::EndExtraction).map(|_| json!({ "cleared": true }))),
    ("progress", extraction),
    ("start", |c| {
        let (archive, to) = (required(c, "archive")?, required(c, "directory")?);
        tool(c, Work::BeginExtraction { archive, to })?;
        Ok(json!({ "started": true }))
    }),
];
pub const FS_TEST: &[(&str, Handler)] = &[("dirisempty", |c| {
    let what = Work::IsEmpty { dir: required(c, "dir")?, files_only: c.params.flag("files_only")? == Some(true) };
    match tool(c, what)? {
        Reply::Yes(empty) => Ok(json!({ "empty": empty as u8 })),
        _ => Err(unexpected()),
    }
})];
pub const IMAGE_MANAGER: &[(&str, Handler)] = &[
    ("convert_file", |c| {
        let what = Work::ConvertImage { file: required(c, "image_file")?, kind: required(c, "type")? };
        Ok(json!({ "converted_file": path(c, what)? }))
    }),
    ("create_thumbnails", thumbnails),
    ("get_dimensions", |c| match tool(c, Work::ImageSize { file: required(c, "image_file")? })? {
        Reply::Image { width, height } => Ok(json!({ "width": width, "height": height })),
        _ => Err(unexpected()),
    }),
    ("resize_image", |c| {
        let keep_as = c.params.text("save_original_as").map(str::to_owned);
        let (width, height) = (number(c, "width")?, number(c, "height")?);
        Ok(json!(path(c, Work::ResizeImage { file: required(c, "image_file")?, width, height, keep_as })?))
    }),
];
pub const PASSWD: &[(&str, Handler)] = &[("has_user_config_file", |c| match tool(c, Work::MysqlUser)? {
    Reply::Name(name) => Ok(json!({ "has_mycnf_for_cpuser": (name.as_deref() == Some(c.user)) as u8 })),
    _ => Err(unexpected()),
})];
pub const TRASH: &[(&str, Handler)] = &[
    ("remove", |c| match tool(c, Work::DeleteForGood { path: required(c, "path")? })? {
        Reply::Yes(true) => Ok(json!({ "removed": true })),
        Reply::Yes(false) => Ok(json!({ "removed": true, "alreadyGone": true })),
        _ => Err(unexpected()),
    }),
    ("usage", |c| match tool(c, Work::TrashSize)? {
        Reply::Trash(found) => {
            let (bytes, items) = found.unwrap_or_default();
            Ok(json!({ "bytes": bytes, "items": items, "exists": found.is_some() as u8 }))
        }
        _ => Err(unexpected()),
    }),
];
pub const DIRECTORY_PROTECTION: &[(&str, Handler)] = &[("list_directories", |c| {
    let leech::Reply::Folders(watched) = leech(c, leech::Op::List { account: c.user.into() })? else {
        return Err(unexpected());
    };
    crate::folders::around(c, |f| json!({ "has_leech_protection": watched.contains(&f.path) as u8 }))
})];
/// Ours. Nothing in the documentation reads or changes this in this form.
pub const PANEL_KEEL_FILES: &[(&str, Handler)] = &[
    ("get_compression", |c| compressed(c, required(c, "dir")?)),
    ("set_compression", |c| {
        let (dir, types) = (required(c, "dir")?, crate::personal::texts(c, "type")?);
        tool(c, Work::SetCompressed { dir: dir.clone(), types })?;
        compressed(c, dir)
    }),
    ("get_leech_protection", |c| watched(c, required(c, "dir")?)),
    ("set_leech_protection", |c| {
        let act = match c.params.required("action")? {
            "redirect" => leech::Act::Redirect(required(c, "url")?),
            "close" => leech::Act::Close,
            "tell" => leech::Act::Tell,
            _ => return Err("“action” must be redirect, close or tell.".into()),
        };
        if c.params.text("url").is_some() && !matches!(act, leech::Act::Redirect(_)) {
            return Err("“url” belongs to the action “redirect”.".into());
        }
        let (dir, most) = (required(c, "dir")?, number(c, "logins")?);
        let rule = leech::Rule { most, act, email: c.params.text("email").map(str::to_owned) };
        leech(c, leech::Op::Set { account: c.user.into(), dir: dir.clone(), rule })?;
        watched(c, dir)
    }),
    ("delete_leech_protection", |c| {
        let dir = required(c, "dir")?;
        leech(c, leech::Op::Delete { account: c.user.into(), dir: dir.clone() })?;
        watched(c, dir)
    }),
];
/// These join `domains::MIME`.
pub const ADD_HANDLER: Handler = |c| handler(c, true);
pub const DELETE_HANDLER: Handler = |c| handler(c, false);

fn tool(c: &Ctx, what: Work) -> Result<Reply, Stop> {
    match file_work(c, files::Work::Tool(what))? {
        Files::Tool(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn leech(c: &Ctx, op: leech::Op) -> Result<leech::Reply, Stop> {
    match c.call(Op::Leech(op))? {
        AnyReply::Leech(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn watched(c: &Ctx, dir: String) -> Handled {
    let leech::Reply::Folder { path, protected, rule, over, closed } =
        leech(c, leech::Op::Look { account: c.user.into(), dir })?
    else {
        return Err(unexpected());
    };
    let (act, url) = match rule.as_ref().map(|r| &r.act) {
        None => ("", ""),
        Some(leech::Act::Tell) => ("tell", ""),
        Some(leech::Act::Close) => ("close", ""),
        Some(leech::Act::Redirect(to)) => ("redirect", to.as_str()),
    };
    let over: Vec<Value> = over.iter().map(|(user, until)| json!({ "user": user, "until": until })).collect();
    Ok(json!({
        "path": path, "protected": protected as u8, "enabled": rule.is_some() as u8, "action": act, "url": url,
        "logins": rule.as_ref().map_or(0, |r| r.most),
        "email": rule.as_ref().and_then(|r| r.email.as_deref()).unwrap_or_default(),
        "over": over, "closed": closed,
    }))
}

fn required(c: &Ctx, name: &str) -> Result<String, Stop> {
    Ok(c.params.required(name)?.into())
}

fn number(c: &Ctx, name: &str) -> Result<u32, Stop> {
    c.params.required(name)?.parse().map_err(|_| format!("“{name}” must be a whole number.").into())
}

fn path(c: &Ctx, what: Work) -> Result<String, Stop> {
    match tool(c, what)? {
        Reply::Path(path) => Ok(path),
        _ => Err(unexpected()),
    }
}

fn below(dir: &str, name: &str) -> String {
    format!("{}/{name}", dir.trim_end_matches('/'))
}

fn absolute(home: &str, path: &str) -> String {
    match path.trim_end_matches('/') {
        "" | "." => home.into(),
        p if p.starts_with('/') => p.into(),
        p => format!("{home}/{}", p.trim_start_matches("./")),
    }
}

// ---- sizes ----

fn folder(f: &FolderSize, contents: Value) -> Value {
    let inside = f.inside.as_ref();
    json!({
        "name": f.name, "owner": f.owner, "type": "dir", "usage": f.own, "contents": contents,
        "contained_usage": inside.map(|i| i.all), "user_contained_usage": inside.map(|i| i.mine),
        "traversible": inside.is_some() as u8,
    })
}

fn sizes(c: &Ctx) -> Handled {
    // Undocumented here: every answer is counted anew, so there is no old one to avoid.
    c.params.flag("nocache")?;
    let path = c.params.text("path");
    let work = Work::Sizes { path: path.unwrap_or_default().into() };
    let Reply::Sizes { folder: whole, inside } = tool(c, work)? else { return Err(unexpected()) };
    let rows: Vec<Value> = inside.iter().map(|f| folder(f, json!(f.inside.as_ref().map(|i| i.folders)))).collect();
    let mut all = folder(&whole, json!(rows));
    all["name"] = match path {
        Some(path) => json!(path),
        None => json!(home(c)?),
    };
    Ok(all)
}

/// The size of all databases. Nothing if the server cannot be asked.
pub(crate) fn databases(c: &Ctx) -> Result<Option<Vec<u64>>, Stop> {
    let op = panelkeel_proto::Op::Db(db::Op::Databases { account: c.user.into() });
    sizes_of(c, "MySQL", c.call(op), |reply| match reply {
        panelkeel_proto::Reply::Db(db::Reply::Databases(all)) => {
            Some(all.into_iter().map(|d| d.bytes.unwrap_or(0)).collect())
        }
        _ => None,
    })
}

pub(crate) fn pg_databases(c: &Ctx) -> Result<Option<Vec<u64>>, Stop> {
    let op = panelkeel_proto::Op::Pg(pg::Op::Databases { account: c.user.into() });
    sizes_of(c, "PostgreSQL", c.call(op), |reply| match reply {
        panelkeel_proto::Reply::Pg(pg::Reply::Databases(all)) => {
            Some(all.into_iter().map(|d| d.bytes.unwrap_or(0)).collect())
        }
        _ => None,
    })
}

fn sizes_of(
    c: &Ctx,
    server: &str,
    answer: Result<panelkeel_proto::Reply, Stop>,
    read: impl Fn(panelkeel_proto::Reply) -> Option<Vec<u64>>,
) -> Result<Option<Vec<u64>>, Stop> {
    match answer {
        Ok(reply) => read(reply).map(Some).ok_or_else(unexpected),
        Err(Stop::Message(why)) => {
            c.warn(format!("The {server} databases could not be counted: {why}"));
            Ok(None)
        }
        Err(other) => Err(other),
    }
}

fn with_extras(c: &Ctx) -> Handled {
    let homedir = sizes(c)?;
    let mail = tool(c, Work::Sizes { path: "mail".into() });
    let mail = match mail {
        Ok(Reply::Sizes { folder, .. }) => folder.inside.map_or(0, |i| i.all),
        Ok(_) => return Err(unexpected()),
        // Documented for an account without this folder.
        Err(Stop::Message(_)) => 0,
        Err(other) => return Err(other),
    };
    let (used, _, limit) = crate::quota::usage(c)?;
    let sum = |all: Option<Vec<u64>>| all.map(|a| a.iter().sum::<u64>());
    Ok(json!([{
        "homedir": homedir, "mailaccounts": mail, "mysql": sum(databases(c)?), "pgsql": sum(pg_databases(c)?),
        // Neither archives of mail nor mailing lists take space outside of what is counted above.
        "mailarchives": 0, "mailman": 0, "skipmailman": "1",
        "quotalimit": (limit > 0).then(|| limit.saturating_mul(1 << 20)), "quotaused": used,
    }]))
}

fn extraction(c: &Ctx) -> Handled {
    let Reply::Extraction(found) = tool(c, Work::Extraction)? else { return Err(unexpected()) };
    let Some(Extraction { started, done, total, estimated }) = found else {
        return Ok(json!({
            "state": "none", "percent": 0, "currentBytes": 0, "totalBytes": 0, "totalBytesEstimated": 0,
            "elapsedSeconds": 0, "startedAtEpoch": null,
        }));
    };
    let elapsed = (chrono::Utc::now().timestamp() - started).max(0);
    // Undocumented: after how long nothing more is expected.
    let state = if elapsed > 3600 { "timeout" } else { "inprogress" };
    Ok(json!({
        "state": state, "percent": (done.saturating_mul(100) / total.max(1)).min(99), "currentBytes": done,
        "totalBytes": total, "totalBytesEstimated": estimated as u8, "elapsedSeconds": elapsed,
        "startedAtEpoch": started,
    }))
}

// ---- pictures ----

fn thumbnails(c: &Ctx) -> Handled {
    let dir = required(c, "dir")?;
    let what = Work::Thumbnails {
        dir: dir.clone(),
        width: number(c, "width_percentage")?,
        height: number(c, "height_percentage")?,
    };
    let Reply::Thumbnails(all) = tool(c, what)? else { return Err(unexpected()) };
    let dir = absolute(&home(c)?, &dir);
    let row = |t: panelkeel_proto::files::tools::Thumbnail| {
        let small = below(&dir, &format!("thumbnails/tn_{}", t.file));
        let mut row = json!({ "file": below(&dir, &t.file), "thumbnail_file": small });
        if let Some(why) = t.problem {
            row["failed"] = json!(1);
            row["reason"] = json!(why);
        }
        row
    };
    Ok(all.into_iter().map(row).collect())
}

// ---- character sets ----

/// The character set of a file, and its full address.
fn guessed(c: &Ctx) -> Result<(String, String), Stop> {
    let file = absolute(&home(c)?, &required(c, "file")?);
    let (dir, name) = file.rsplit_once('/').unwrap_or(("", &file));
    let read = files::Work::Read { dir: dir.into(), file: name.into() };
    let Files::Content { content, .. } = file_work(c, read)? else { return Err(unexpected()) };
    // Documented as the answer when nothing says more.
    let found = if content.0.is_ascii() { "us-ascii".into() } else { charset::detect(&content.0).to_ascii_lowercase() };
    Ok((found, file))
}

fn guess_file(c: &Ctx) -> Handled {
    let (encoding, file) = guessed(c)?;
    Ok(json!([{ "encoding": encoding, "file": file }]))
}

/// What people still meet in old files.
const CHARSETS: &[&str] = &[
    "utf-8",
    "us-ascii",
    "iso-8859-1",
    "iso-8859-2",
    "iso-8859-7",
    "iso-8859-9",
    "iso-8859-15",
    "windows-1250",
    "windows-1251",
    "windows-1252",
    "windows-1253",
    "windows-1254",
    "windows-1256",
    "koi8-r",
    "big5",
    "gb18030",
    "euc-jp",
    "shift_jis",
    "euc-kr",
];

fn guess_options(c: &Ctx) -> Handled {
    let chosen = match c.params.text("file_charset") {
        Some(name) => {
            Charset::named(name)?;
            name.to_ascii_lowercase()
        }
        None => guessed(c)?.0,
    };
    // Documented: such a file is edited as UTF-8, which it also is.
    let chosen = if chosen == "us-ascii" { "utf-8".into() } else { chosen };
    Ok(encodings(&chosen).into())
}

pub(crate) fn encodings(chosen: &str) -> Vec<Value> {
    let mut all = CHARSETS.to_vec();
    if !all.contains(&chosen) {
        all.push(chosen);
    }
    all.iter().map(|n| json!({ "map": n, "selected": if *n == chosen { "selected" } else { "" } })).collect()
}

// ---- types of files, and what PHP runs ----

const PHP: &str = "application/x-httpd-php";

fn origin(c: &Ctx) -> Result<bool, Stop> {
    match c.params.required("type")? {
        "system" => Ok(true),
        "user" => Ok(false),
        _ => Err("“type” must be system or user.".into()),
    }
}

fn dotted(ending: &str) -> String {
    format!(".{}", ending.trim_start_matches('.'))
}

pub fn list_handlers(c: &Ctx) -> Handled {
    let system = origin(c)?;
    let endings = if system {
        web::PHP_ENDINGS.iter().map(|e| (*e).to_owned()).collect()
    } else {
        match crate::php::call(c, web::Op::PhpEndings { account: c.user.into() })? {
            web::Reply::PhpEndings(all) => all,
            _ => return Err(unexpected()),
        }
    };
    let origin = if system { "system" } else { "user" };
    Ok(endings.iter().map(|e| json!({ "extension": dotted(e), "handler": PHP, "origin": origin })).collect())
}

/// PHP is the only program that runs files of a website here.
fn handler(c: &Ctx, on: bool) -> Handled {
    if on {
        let name = c.params.required("handler")?;
        // Each version of PHP has a name of its own, but a website decides on its version for all its files.
        if name != PHP && !name.starts_with("application/x-httpd-ea-php") {
            return Err(format!("“handler” can only be {PHP}. This server runs files with nothing but PHP.").into());
        }
        if name != PHP {
            c.warn("The files run with the PHP version of their website, not with the one in “handler”.");
        }
    }
    let endings = c.params.required("extension")?;
    // Undocumented: several, as in a list of file names.
    for ending in endings.split_whitespace() {
        let op = web::Op::SetPhpEnding { account: c.user.into(), ending: ending.into(), on };
        crate::php::call(c, op)?;
    }
    Ok(Value::Null)
}

/// A type counts for every website of the account, so it goes to each of their folders.
fn docroots(c: &Ctx) -> Result<Vec<String>, Stop> {
    let mut all: Vec<String> = crate::domains::account(c)?.websites.into_iter().map(|w| w.docroot).collect();
    all.sort();
    // The settings of a folder also count in the folders below it.
    let mut out: Vec<String> = vec![];
    for dir in all {
        if !out.iter().any(|o| dir == *o || dir.starts_with(&format!("{o}/"))) {
            out.push(dir);
        }
    }
    Ok(out)
}

pub fn list_types(c: &Ctx) -> Handled {
    if origin(c)? {
        return Ok(system_types(&std::fs::read_to_string("/etc/mime.types").unwrap_or_else(|_| {
            c.warn("The web server's list of types cannot be read.");
            String::new()
        })));
    }
    let Reply::Types(all) = tool(c, Work::Types { dirs: docroots(c)? })? else { return Err(unexpected()) };
    // Undocumented: what changes how a file runs is not a type of file.
    let real = all.iter().filter(|t| !t.value.starts_with("application/x-httpd-"));
    Ok(real.map(|t: &FileType| json!({ "type": t.value, "extension": dotted(&t.ending), "origin": "user" })).collect())
}

/// One row for each type, with its endings in one text, as the web server's own list has them.
fn system_types(list: &str) -> Value {
    let lines = list.lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.trim().split_once(char::is_whitespace));
    lines
        .map(|(kind, endings)| {
            let endings: Vec<String> = endings.split_whitespace().map(dotted).collect();
            json!({ "type": kind, "extension": endings.join(" "), "origin": "system" })
        })
        .collect()
}

pub fn add_type(c: &Ctx) -> Handled {
    let value = required(c, "type")?;
    for ending in c.params.required("extension")?.split_whitespace() {
        let ending = ending.trim_start_matches('.').into();
        tool(c, Work::AddType { dirs: docroots(c)?, ending, value: value.clone() })?;
    }
    c.notes.borrow_mut().push("Websites that you add later do not have this type until you add it again.".into());
    Ok(Value::Null)
}

pub fn remove_type(c: &Ctx) -> Handled {
    tool(c, Work::RemoveType { dirs: docroots(c)?, value: required(c, "type")? })?;
    Ok(Value::Null)
}

/// Undocumented what it looks up: an answer has nothing but the two values of the question.
pub fn redirect_info(c: &Ctx) -> Handled {
    Ok(json!({ "domain": c.params.required("domain")?, "url": c.params.required("url")? }))
}

fn compressed(c: &Ctx, dir: String) -> Handled {
    match tool(c, Work::Compressed { dir })? {
        Reply::Compressed(types) => Ok(json!({ "types": types })),
        _ => Err(unexpected()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_web_servers_list_is_read() {
        let list = "# types\ntext/html\t\t\thtml htm\napplication/none\nimage/png png\n";
        let rows = system_types(list);
        assert_eq!(rows[0], json!({ "type": "text/html", "extension": ".html .htm", "origin": "system" }));
        assert_eq!(rows.as_array().map(Vec::len), Some(2));
    }

    #[test]
    fn addresses_are_absolute() {
        for (path, want) in [("", "/home/a"), ("x/y/", "/home/a/x/y"), ("/home/a/x", "/home/a/x"), ("./x", "/home/a/x")]
        {
            assert_eq!(absolute("/home/a", path), want);
        }
    }
}
