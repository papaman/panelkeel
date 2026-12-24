//! Writes down what the tests called, for the report on completeness
//! (not part of the public repository). Does nothing unless `PANELKEEL_RECORD` names a folder.

use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::Write;
use std::sync::Mutex;

/// Tests run in threads of one process, and each process has a file of its own.
static FILE: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// A call that succeeded and matched the documentation. `accepted` are the places where a difference is known.
pub fn answer(function: &str, pairs: &[(&str, &str)], accepted: &[&str], answer: &Value) {
    let Some(folder) = std::env::var_os("PANELKEEL_RECORD") else { return };
    let mut fields = BTreeSet::new();
    walk(answer, "", &mut fields);
    let params: Vec<_> = pairs.iter().map(|(name, _)| name).collect();
    let line = json!({ "function": function, "params": params, "accepted": accepted, "fields": fields });

    let mut file = FILE.lock().unwrap();
    let file = file.get_or_insert_with(|| {
        let path = std::path::Path::new(&folder).join(format!("{}.jsonl", std::process::id()));
        let mut file = std::fs::File::create(path).unwrap();
        let all = json!({
            "whmapi1": panelkeel_admin::functions().collect::<Vec<_>>(),
            "uapi": panelkeel_uapi::functions().collect::<Vec<_>>(),
            "api2": panelkeel_uapi::api2::functions().collect::<Vec<_>>(),
        });
        writeln!(file, "{all}").unwrap();
        file
    });
    writeln!(file, "{line}").unwrap();
}

/// The path of every value, with `[]` for the rows of a list.
fn walk(value: &Value, at: &str, out: &mut BTreeSet<String>) {
    out.insert(at.to_owned());
    match value {
        Value::Object(o) => o.iter().for_each(|(k, v)| walk(v, &format!("{at}.{k}"), out)),
        Value::Array(rows) => rows.iter().for_each(|r| walk(r, &format!("{at}[]"), out)),
        _ => {}
    }
}
