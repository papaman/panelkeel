//! `Fileman`, against the published shapes.

use panelkeel_proto::files::Reply;
use panelkeel_testing::Client;
use panelkeel_uapi::fileman::FUNCTIONS;
use serde_json::{Value, json};
use std::path::PathBuf;

fn client() -> (Client, PathBuf) {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    let mut home = PathBuf::new();
    c.system(|s| home = s.files.0.home("alice", "/home/alice").root);
    (c, home)
}

fn upload(c: &Client, text: &str, name: &str) -> String {
    let mut stored = None;
    c.system(|s| stored = Some(s.files.0.home("alice", "/home/alice").receive(text.as_bytes()).unwrap()));
    let Some(Reply::Received { id, .. }) = stored else { panic!() };
    format!("{id}/{name}")
}

fn api2(c: &Client, function: &str, pairs: &[(&str, &str)]) -> Value {
    let params = panelkeel_api::Params::new(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    let auth = || panelkeel_proto::Auth::LocalRoot;
    match panelkeel_uapi::api2::dispatch("Fileman", function, "alice", &params, &auth, &c.broker) {
        panelkeel_uapi::Response::Answer(a) => a["cpanelresult"].clone(),
        panelkeel_uapi::Response::AccessDenied => panic!("denied"),
    }
}

#[test]
fn every_function_matches_the_documentation() {
    let (mut c, home) = client();
    let c = &mut c;
    const A: &str = "alice";
    // Documented: null where there is no text or no stored file.
    c.accept("Fileman/view_file", ".content: null is not string");
    c.accept("Fileman/upload_files", ".size: null is not integer");
    // Documented: only if asked.
    c.accept("Fileman/upload_files", ".diskinfo: missing");
    // The text of the documentation names these too.
    c.accept("Fileman/upload_files", "_humansize: not documented");

    let at = ("dir", "/home/alice/public_html");
    let saved = c.uapi_good(A, "Fileman/save_file_content", &[at, ("file", "index.html"), ("content", "<p>é</p>")]);
    assert_eq!(saved["path"], "/home/alice/public_html/index.html");
    let read = c.uapi_good(A, "Fileman/get_file_content", &[at, ("file", "index.html")]);
    assert_eq!((&read["content"], &read["from_charset"]), (&json!("<p>é</p>"), &json!("UTF-8")));
    let latin = [at, ("file", "l.html"), ("content", "é"), ("to_charset", "ISO-8859-1")];
    c.uapi_good(A, "Fileman/save_file_content", &latin);
    assert_eq!(std::fs::read(home.join("public_html/l.html")).unwrap(), b"\xe9");
    let read = [at, ("file", "l.html"), ("from_charset", "ISO-8859-1"), ("to_charset", "UTF-8")];
    assert_eq!(c.uapi_good(A, "Fileman/get_file_content", &read)["content"], "é");
    let ascii = [at, ("file", "l.html"), ("content", "é"), ("to_charset", "ASCII"), ("fallback", "0")];
    c.uapi_bad(A, "Fileman/save_file_content", &ascii);
    let fallback = c.uapi_good(A, "Fileman/save_file_content", &ascii[..4]);
    assert_eq!(fallback["to_charset"], "UTF-8");
    c.uapi_bad(A, "Fileman/get_file_content", &[at, ("file", "missing")]);
    let page = [("content", "aé"), ("to_charset", "ASCII")];
    c.uapi_bad(A, "Fileman/transcode", &page);
    let drop = [page[0], page[1], ("discard_illegal", "1")];
    assert_eq!(c.uapi_good(A, "Fileman/transcode", &drop)["content"], "a");

    let made = c.uapi_good(A, "Fileman/mkdir", &[("path", at.1), ("name", "images"), ("permissions", "0750")]);
    assert_eq!(made, json!([{"name": "images", "path": "/home/alice/public_html", "permissions": "0750"}]));
    c.uapi_bad(A, "Fileman/mkdir", &[("path", at.1), ("name", "images")]);
    c.uapi_bad(A, "Fileman/mkdir", &[("name", "x"), ("permissions", "1755")]);
    assert_eq!(c.uapi_bad(A, "Fileman/mkdir", &[]), "No name specified.");
    let template = [("name", "new.html"), ("template", "HTML Document")];
    assert_eq!(c.uapi_good(A, "Fileman/mkfile", &template)[0]["permissions"], "0644");
    c.uapi_bad(A, "Fileman/mkfile", &[("name", "y"), ("template", "../passwd")]);

    let all = [("check_for_leaf_directories", "1"), ("include_mime", "1"), ("include_permissions", "1")];
    let list = c.uapi_good(A, "Fileman/list_files", &[at, all[0], all[1], all[2], ("show_hidden", "1")]);
    assert_eq!(list["dirs"][0]["file"], "images");
    assert_eq!((&list["files"][0]["nicemode"], &list["files"][0]["mimename"]), (&json!(644), &json!("text-html")));
    let only = c.uapi(A, "Fileman/list_files", &[at, ("types", "dir|link")]);
    assert_eq!(only["data"]["files"], json!([]));
    let named = c.uapi(A, "Fileman/list_files", &[at, ("limit_to_list", "1"), ("filepath-l.html", "l.html")]);
    assert_eq!(named["data"]["files"].as_array().unwrap().len(), 1);
    let info = c.uapi_good(A, "Fileman/get_file_information", &[("path", at.1), all[0], all[1], all[2]]);
    assert_eq!((&info["isleaf"], &info["mimename"]), (&json!(1), &json!("publichtml")));
    let names = c.uapi_good(A, "Fileman/autocompletedir", &[("path", "pub"), ("list_all", "0")]);
    assert_eq!(names, json!([{"file": "public_html"}]));
    let real = c.uapi_good(A, "Fileman/getabsdir", &[("dir", "/home/alice/public_html/../x/.")]);
    assert_eq!(real[0]["absdir"], "/home/alice/x");
    let disk = c.uapi_good(A, "Fileman/getdiskinfo", &[]);
    assert_eq!((&disk[0]["fileslimit"], &disk[0]["filesused"]), (&json!("∞"), &json!(3)));
    assert_eq!(disk[0]["file_upload_max_bytes_humansize"], "90.95\u{a0}TB");
    let kind = c.uapi_good(A, "Fileman/getedittype", &[at, ("file", "index.html")]);
    assert_eq!(kind, json!([{"type": "html"}]));
    assert_eq!(c.uapi_good(A, "Fileman/getedittype", &[])[0]["type"], "generic");
    assert_eq!(c.uapi_good(A, "Fileman/view_file", &[at, ("file", "index.html")])["view"], "text");
    let every = "size|atime|mtime|ctime|user|group|usage|type|mode|other";
    let found = c.uapi_good(A, "Fileman/search", &[("regex", r"\.html$"), ("attributes", every)]);
    assert_eq!(found.as_array().unwrap().len(), 3);
    c.uapi_bad(A, "Fileman/search", &[("regex", "(")]);

    let pair = |a, b| [("source", a), ("destination", b)];
    c.uapi_good(A, "Fileman/copy_file", &pair("public_html/index.html", "copy.html"));
    c.uapi_bad(A, "Fileman/copy_file", &pair("public_html/index.html", "copy.html"));
    c.uapi_good(A, "Fileman/rename_file", &pair("copy.html", "renamed.html"));
    c.uapi_bad(A, "Fileman/rename_file", &pair("renamed.html", "public_html/x.html"));
    let to = c.uapi_good(A, "Fileman/move_file", &pair("renamed.html", "public_html/images"));
    assert_eq!(to["dest"], "/home/alice/public_html/images/renamed.html");
    c.uapi_good(A, "Fileman/set_permissions", &[("path", "new.html"), ("permissions", "600")]);
    c.uapi_bad(A, "Fileman/set_permissions", &[("path", "new.html"), ("permissions", "7")]);
    c.uapi_bad(A, "Fileman/set_permissions", &[("path", "/etc/passwd"), ("permissions", "0600")]);

    let sources = [("source", "public_html/images"), ("source-1", "public_html/index.html")];
    let archive = [sources[0], sources[1], ("destination", "backups/site.tar.gz"), ("type", "tar.gz")];
    let packed = c.uapi_good(A, "Fileman/compress_files", &archive);
    assert_eq!(packed["output"], "images/\nimages/renamed.html\nindex.html\n");
    let out = c.uapi_good(A, "Fileman/extract_file", &pair("backups/site.tar.gz", "public_html/restored"));
    assert_eq!(out["destination"], "/home/alice/public_html/restored");
    let listing = c.uapi_good(A, "Fileman/view_file", &[("dir", "backups"), ("file", "site.tar.gz")]);
    assert_eq!(listing["view"], "listing");

    let gone = c.uapi_good(A, "Fileman/trash_file", &[("path", "new.html")]);
    assert_eq!(gone["trash_leaf"], "new.html");
    c.uapi_good(A, "Fileman/restore_from_trash", &[("path", "/home/alice/new.html")]);
    c.uapi_good(A, "Fileman/trash_file", &[("path", "new.html")]);
    c.uapi_good(A, "Fileman/delete_from_trash", &[("path", ".trash/new.html")]);
    c.uapi_good(A, "Fileman/empty_trash", &[("older_than", "31")]);
    c.uapi_good(A, "Fileman/delete_file", &[("path", "public_html/restored")]);
    c.uapi_bad(A, "Fileman/delete_file", &[("path", "/")]);

    c.uapi_bad(A, "Fileman/upload_files", &[("dir", "up")]);
    let (one, two) = (upload(c, "one", "a.png"), upload(c, "two", "a.png"));
    let answer = c.uapi_good(A, "Fileman/upload_files", &[("dir", "up"), ("get_disk_info", "1"), ("file-0", &one)]);
    assert_eq!((&answer["succeeded"], &answer["uploads"][0]["size"]), (&json!(1), &json!(3)));
    let again = c.uapi_good(A, "Fileman/upload_files", &[("dir", "up"), ("file-0", &two)]);
    assert_eq!(again["failed"], 1);
    assert!(again["uploads"][0]["reason"].as_str().unwrap().contains("already exists"));
    let (one, two) = (upload(c, "one", "b.png"), upload(c, "two", "b.png"));
    let both = c.uapi(A, "Fileman/upload_files", &[("file-0", &one), ("file-1", &two)]);
    assert_eq!(both["data"]["uploads"][1]["file"], "b-2.png");

    let names: Vec<String> = FUNCTIONS.iter().map(|(n, _)| format!("Fileman/{n}")).collect();
    c.assert_all_checked(names.iter().map(String::as_str));
}

#[test]
fn api_2_does_the_same() {
    let (c, home) = client();
    let row = |c: &Client, op: &str, more: &[(&str, &str)]| {
        let answer = api2(c, "fileop", &[&[("op", op)], more].concat());
        answer["data"][0].clone()
    };
    api2(&c, "savefile", &[("path", "/home/alice"), ("filename", "a b.txt"), ("content", "x")]);
    let twice = [("sourcefiles", "a%20b.txt"), ("destfiles", "public_html"), ("doubledecode", "1")];
    let copied = row(&c, "copy", &twice);
    assert_eq!(copied["dest"], "/home/alice/public_html/a b.txt", "{copied}");
    assert_eq!(row(&c, "copy", &twice)["result"], 0);
    let one = ("sourcefiles", "public_html/a b.txt");
    assert_eq!(row(&c, "chmod", &[one, ("metadata", "0600")])["result"], 1);
    assert_eq!(row(&c, "link", &[one, ("destfiles", "l")])["result"], 1);
    assert!(home.join("l").is_symlink());
    assert_eq!(row(&c, "unlink", &[("sourcefiles", "l")])["result"], 1);
    let zip = [("sourcefiles", "a b.txt,public_html"), ("destfiles", "all.zip"), ("metadata", "zip")];
    assert_eq!(row(&c, "compress", &zip)["output"], "a b.txt\npublic_html/\npublic_html/a b.txt\n");
    assert_eq!(row(&c, "extract", &[("sourcefiles", "all.zip"), ("destfiles", "out")])["result"], 1);
    assert_eq!(row(&c, "trash", &[one])["dest"], "a b.txt");
    assert_eq!(row(&c, "restorefile", &[one])["result"], 1);
    assert_eq!(api2(&c, "fileop", &[("op", "format"), one])["event"]["result"], 0);
    let made = api2(&c, "mkdir", &[("path", "/home/alice"), ("name", "n")]);
    assert_eq!(made["data"][0], json!({"name": "n", "path": "/home/alice", "permissions": "0755"}));

    let list = api2(&c, "listfiles", &[("dir", "/home/alice"), ("needmime", "1"), ("checkleaf", "1")]);
    let names = |v: &Value| -> Vec<String> {
        v.as_array().unwrap().iter().map(|f| f["file"].as_str().unwrap().to_owned()).collect()
    };
    assert!(names(&list["files"]).contains(&"a b.txt".into()) && names(&list["dirs"]).contains(&"n".into()), "{list}");
    let empty = list["dirs"].as_array().unwrap().iter().find(|d| d["file"] == "n").unwrap();
    assert_eq!((&empty["isleaf"], &list["data"]), (&json!(1), &json!([])));
    let one = [("dir", "/home/alice"), ("filelist", "1"), ("filepath-n", "n"), ("types", "dir")];
    assert_eq!(names(&api2(&c, "listfiles", &one)["dirs"]), ["n"]);

    let which = [("dir", "/home/alice"), ("files", "a b.txt|none")];
    for f in ["statfiles", "viewfile"] {
        let rows = api2(&c, f, &which)["data"].clone();
        assert_eq!((&rows[0]["rawmimetype"], &rows[0]["size"]), (&json!("text/plain"), &json!(1)), "{rows}");
        assert_eq!((&rows[1]["exists"], &rows[1]["file"]), (&json!(0), &json!("none")));
    }
    assert_eq!(api2(&c, "getdir", &[("dir", "n")])["data"], json!([{ "dir": "%2fhome%2falice%2fn" }]));
    assert_eq!(api2(&c, "getdir", &[])["data"], json!([{ "dir": "%2fhome%2falice" }]));
    let parts = json!([{ "dirpart": "n", "dirurl": "/n/" }]);
    assert_eq!(api2(&c, "getpath", &[("dir", "/home/alice/n")])["data"][0]["dirparts"], parts);
    let above = api2(&c, "getpath", &[("dir", "../bob")]);
    assert_eq!(above["data"][0]["dir"], "/home/alice/bob", "{above}");
    let found = names(&api2(&c, "autocompletedir", &[("path", "/home/alice"), ("dirsonly", "1")])["data"]);
    assert!(found.contains(&"n".into()) && !found.contains(&"a b.txt".into()), "{found:?}");
    assert!(names(&api2(&c, "autocompletedir", &[])["data"]).contains(&"n".into()));
}
