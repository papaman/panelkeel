//! API 2 functions about files that are not in `Fileman`: `DiskUsage`,
//! `Encoding`, `FSTest`, `Mime`, `NVData`, `HttpUtils` and `UserHttpUtils`.

use super::{Handler, Rows, all, uapi};
use crate::{Ctx, tools, unexpected};
use panelkeel_proto::{Op, Reply, webserver};
use serde_json::{Map, Value, json};

pub const DISK_USAGE: &[(&str, Handler)] = &[
    ("buildcache", no_cache),
    ("clearcache", no_cache),
    ("fetchdiskusage", |c| all(uapi(c, "DiskUsage", "fetchdiskusage", &[]))),
    ("fetchdiskusagewithextras", |c| all(uapi(c, "DiskUsage", "fetchdiskusagewithextras", &[]))),
];

pub const ENCODING: &[(&str, Handler)] = &[
    ("get_encodings", |_| Ok(tools::encodings("utf-8"))),
    ("guess_file", |c| all(uapi(c, "Encoding", "guess_file", &[]))),
    ("guess_file_opts", |c| all(uapi(c, "Encoding", "guess_file_opts", &[]))),
];

pub const FS_TEST: &[(&str, Handler)] = &[("dirisempty", |c| {
    if c.params.text("regex_ext").is_some() {
        return Err("“regex_ext” is not supported. Leave it out to look at every file.".into());
    }
    let empty = uapi(c, "FSTest", "dirisempty", &[])?["empty"] == 1;
    // Documented: nothing at all for a folder that is not empty.
    Ok(if empty { vec![json!(1)] } else { vec![] })
})];

pub const HTTP_UTILS: &[(&str, Handler)] =
    &[("getdirindices", |c| match c.call(Op::WebServer(webserver::Op::Index))? {
        Reply::WebServer(webserver::Reply::Index(names)) => {
            Ok(names.iter().map(|name| json!({ "index": name })).collect())
        }
        _ => Err(unexpected()),
    })];

pub const MIME: &[(&str, Handler)] = &[
    ("list_hotlinks", |c| all(uapi(c, "Mime", "list_hotlinks", &[]))),
    ("listhandlers", |c| both(c, "list_handlers")),
    ("listmime", |c| both(c, "list_mime")),
    ("listredirects", |c| {
        let mut rows = all(uapi(c, "Mime", "list_redirects", &[]))?;
        rows.iter_mut().filter_map(Value::as_object_mut).for_each(|r| drop(r.remove("statuscode")));
        Ok(rows)
    }),
    ("redirectname", |c| {
        let domain = c.params.required("domain")?;
        let found = uapi(c, "Mime", "get_redirect", &[])?;
        let url = if found["redirection_enabled"] == 1 { found["url"].clone() } else { Value::Null };
        Ok(vec![json!({ "domain": domain, "url": url })])
    }),
    // Undocumented what it is for: the published answer has the address of the question and nothing else.
    ("redirecturlname", |c| Ok(vec![json!({ "domain": null, "url": c.params.required("url")? })])),
];

/// Small values that a plugin or a screen keeps for a customer. The same store as UAPI `Personalization`.
pub const NV_DATA: &[(&str, Handler)] = &[
    ("get", |c| {
        let names = names(c)?;
        let found = uapi(c, "Personalization", "get", &[("names", &json!(names).to_string())])?;
        let value = |n: &String| found["personalization"][n]["value"].clone();
        Ok(names.iter().map(|n| json!({ "name": n, "value": value(n) })).collect())
    }),
    ("set", |c| {
        let names = names(c)?;
        let value = |n: &String| match c.params.get(n) {
            Some(value) => Ok((n.clone(), json!(value))),
            None => Err(format!("The “{}” parameter with the value is missing.", n.escape_debug())),
        };
        let values = names.iter().map(value).collect::<Result<_, _>>()?;
        store(c, values)?;
        Ok(vec![])
    }),
    ("setall", |c| {
        let given = c.params.iter().filter(|(n, _)| !n.starts_with("api2_"));
        let values: Map<String, Value> = given.map(|(n, v)| (n.to_owned(), json!(v))).collect();
        if values.is_empty() {
            return Err("Give at least one name with its value.".into());
        }
        let names: Vec<String> = values.keys().cloned().collect();
        store(c, values)?;
        Ok(names.iter().map(|n| json!({ "set": n })).collect())
    }),
];

/// The sizes are counted for every answer, so there is nothing to build or to clear.
fn no_cache(c: &Ctx) -> Rows {
    crate::domains::account(c)?;
    Ok(vec![
        json!({ "status": 1, "statusmsg": "Nothing was done: this server counts the sizes anew for each answer." }),
    ])
}

/// The server's and the customer's in one list.
fn both(c: &Ctx, function: &str) -> Rows {
    let mut rows = vec![];
    for origin in ["system", "user"] {
        let shown = match c.params.text(origin) {
            None | Some("yes" | "1") => true,
            Some("no" | "0") => false,
            Some(_) => return Err(format!("“{origin}” must be yes or no.").into()),
        };
        if shown {
            rows.extend(all(uapi(c, "Mime", function, &[("type", origin)]))?);
        }
    }
    rows.iter_mut().for_each(|r| r["ext"] = r["extension"].clone());
    Ok(rows)
}

fn names(c: &Ctx) -> Result<Vec<String>, String> {
    let names = c.params.required("names")?.split('|').filter(|n| !n.is_empty());
    Ok(names.map(str::to_owned).collect())
}

fn store(c: &Ctx, values: Map<String, Value>) -> Result<(), crate::Stop> {
    uapi(c, "Personalization", "set", &[("personalization", &Value::Object(values).to_string())]).map(drop)
}
