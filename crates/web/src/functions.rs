//! The functions of this server and what they take, for the screens where people try them.
//!
//! Only names, and only of functions that work here. `functions.json` has the parameters. A test compares it with the
//! published lists in `conformance/`, which the public repository does not have.

use serde_json::{Map, Value, json};
use std::sync::LazyLock;

static PARAMETERS: LazyLock<Value> =
    LazyLock::new(|| serde_json::from_str(include_str!("functions.json")).expect("a test reads this file"));

/// Loaded by the screens as `customer-functions.js` and `server-functions.js`.
pub static CUSTOMER: LazyLock<String> = LazyLock::new(|| {
    module(&json!({
        "uapi": described(panelkeel_uapi::functions(), "uapi"),
        "api2": described(panelkeel_uapi::api2::functions(), "api2"),
    }))
});

pub static SERVER: LazyLock<String> =
    LazyLock::new(|| module(&described(panelkeel_admin::functions().map(Into::into), "whmapi1")));

fn module(value: &Value) -> String {
    format!("export default {value};\n")
}

/// Each name with its parameters. One that a call must have ends with `*`.
fn described(names: impl Iterator<Item = String>, kind: &str) -> Value {
    let all = &PARAMETERS[kind];
    names.map(|n| (n.clone(), all.get(&n).cloned().unwrap_or_else(|| json!([])))).collect::<Map<_, _>>().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `functions.json` as the published lists and our own one say it. None in the public repository.
    fn published() -> Option<String> {
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../../conformance");
        if ["whmapi1", "uapi", "api2"].iter().any(|n| !std::path::Path::new(&format!("{folder}/{n}.json")).exists()) {
            return None;
        }
        let read = |name: &str| -> Value {
            serde_json::from_slice(&std::fs::read(format!("{folder}/{name}.json")).unwrap()).unwrap()
        };
        let own = read("panelkeel");
        let part = |kind: &str, names: Vec<String>| {
            let mut all = Map::new();
            for list in [&own[kind], &read(kind)["functions"]] {
                for (name, function) in list.as_object().into_iter().flatten() {
                    // The server's functions are published with a group before the name.
                    let short = if kind == "whmapi1" { name.rsplit('/').next().unwrap() } else { name };
                    all.insert(short.trim_start_matches('/').to_owned(), function["params"].clone());
                }
            }
            let line = |name: &String| {
                let params = all.get(name).and_then(Value::as_array).into_iter().flatten().filter_map(|p| match p {
                    Value::String(p) => Some(p.clone()),
                    p => p["name"].as_str().map(|n| if p["required"] == true { format!("{n}*") } else { n.into() }),
                });
                format!("  {}: {}", json!(name), json!(params.collect::<Vec<_>>()))
            };
            // A line for each function, so that branches with different ones can be joined.
            let lines: Vec<_> = names.iter().collect::<std::collections::BTreeSet<_>>().into_iter().map(line).collect();
            format!(" \"{kind}\": {{\n{}\n }}", lines.join(",\n"))
        };
        let parts = [
            part("api2", panelkeel_uapi::api2::functions().collect()),
            part("uapi", panelkeel_uapi::functions().collect()),
            part("whmapi1", panelkeel_admin::functions().map(Into::into).collect()),
        ];
        Some(format!("{{\n{}\n}}\n", parts.join(",\n")))
    }

    #[test]
    fn the_list_is_complete() {
        let Some(wanted) = published() else { return };
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/src/functions.json");
        if std::env::var_os("PANELKEEL_WRITE").is_some() {
            std::fs::write(path, &wanted).unwrap();
        }
        assert!(
            std::fs::read_to_string(path).unwrap() == wanted,
            "write it again: PANELKEEL_WRITE=1 cargo test -p panelkeel-web the_list_is_complete"
        );
    }

    #[test]
    fn functions_name_their_parameters() {
        assert!(CUSTOMER.contains(r#""Fileman/list_files":["dir*""#));
        assert!(CUSTOMER.contains(r#""AddonDomain/deladdondomain":["domain","subdomain"]"#));
        assert!(CUSTOMER.contains(r#""PanelKeelApps/list_commits":["repository_root*""#));
        assert!(SERVER.contains(r#""accountsummary":["#) && SERVER.contains(r#""panelkeel_php":[]"#));
        assert!(!SERVER.contains("360"), "only what this server has");
    }
}
