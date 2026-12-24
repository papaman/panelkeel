//! Request parameters, response envelope and output controls of API 1, and
//! the output controls of UAPI (in [`uapi`]) and of the older API 2 (in [`api2`]).
//!
//! Written from the public documentation. Points the documentation leaves open
//! are marked "undocumented".

pub mod api2;
pub mod uapi;

use serde_json::{Map, Value, json};
use std::cmp::Ordering;

/// Ordered request parameters. Later duplicates win.
#[derive(Debug, Clone, Default)]
pub struct Params(Vec<(String, String)>);

impl Params {
    pub fn new(pairs: impl IntoIterator<Item = (String, String)>) -> Self {
        Self(pairs.into_iter().collect())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }

    /// Like `get`, but treats an empty value as absent.
    pub fn text(&self, key: &str) -> Option<&str> {
        self.get(key).filter(|v| !v.is_empty())
    }

    pub fn required(&self, key: &str) -> Result<&str, String> {
        self.text(key).ok_or_else(|| format!("The “{key}” parameter is required."))
    }

    /// `1`/`0`, and `y`/`n` where the documentation uses those.
    pub fn flag(&self, key: &str) -> Result<Option<bool>, String> {
        match self.text(key) {
            None => Ok(None),
            Some("1" | "y") => Ok(Some(true)),
            Some("0" | "n") => Ok(Some(false)),
            Some(_) => Err(format!("The “{key}” parameter must be 1 or 0.")),
        }
    }

    /// Values of `key`, `key-0`, `key-1`, and so on, in request order.
    pub fn list(&self, key: &str) -> Vec<String> {
        self.0
            .iter()
            .filter(|(k, v)| {
                !v.is_empty()
                    && (k == key
                        || k.strip_prefix(key)
                            .and_then(|r| r.strip_prefix('-'))
                            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
            })
            .map(|(_, v)| v.clone())
            .collect()
    }

    /// Like `list`, but in the order of the numbers and with empty values, for
    /// parameters that belong together: the second `key` goes with the second `crt`.
    pub fn numbered(&self, key: &str) -> Vec<String> {
        let number = |k: &str| match k.strip_prefix(key)? {
            "" => Some(None),
            rest => rest.strip_prefix('-')?.parse::<u32>().ok().map(Some),
        };
        let mut all: Vec<_> = self.0.iter().filter_map(|(k, v)| Some((number(k)?, v.clone()))).collect();
        all.sort_by_key(|(n, _)| *n);
        all.into_iter().map(|(_, v)| v).collect()
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(|(k, _)| k.as_str())
    }

    pub fn pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    fn enabled(&self, key: &str) -> bool {
        self.get(key) == Some("1")
    }

    /// The letters used in `prefix.<letters>[suffix]`, in a, b, ..., z, aa order.
    fn letters(&self, prefix: &str, suffix: &str) -> Vec<String> {
        let mut out: Vec<String> = self
            .0
            .iter()
            .filter_map(|(k, _)| k.strip_prefix(prefix)?.strip_suffix(suffix))
            .filter(|l| !l.is_empty() && *l != "enable" && l.bytes().all(|b| b.is_ascii_lowercase()))
            .map(str::to_owned)
            .collect();
        out.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        out.dedup();
        out
    }
}

pub fn ok(command: &str, reason: &str, data: Option<Value>, raw: Option<String>) -> Value {
    envelope(command, 1, reason, data, raw)
}

pub fn fail(command: &str, reason: &str) -> Value {
    envelope(command, 0, reason, None, None)
}

fn envelope(command: &str, result: u8, reason: &str, data: Option<Value>, raw: Option<String>) -> Value {
    let mut v = json!({"metadata": {"command": command, "reason": reason, "result": result, "version": 1}});
    if let Some(d) = data {
        v["data"] = d;
    }
    if let Some(r) = raw {
        v["metadata"]["output"] = json!({ "raw": r });
    }
    v
}

/// Applies `api.filter`, `api.columns`, `api.sort` and `api.chunk` to the first
/// list of records under `data`.
///
/// The order is undocumented. Columns run before sorting because the
/// documentation says a sort key must be a displayed column.
pub fn apply_output_controls(params: &Params, response: &mut Value) -> Result<(), String> {
    let Some(rows) = response
        .get_mut("data")
        .and_then(Value::as_object_mut)
        .and_then(|d| d.values_mut().find_map(Value::as_array_mut))
    else {
        return Ok(());
    };

    if params.enabled("api.filter.enable") {
        for l in params.letters("api.filter.", ".field") {
            let field = params.get(&format!("api.filter.{l}.field")).unwrap_or_default();
            let arg = params.get(&format!("api.filter.{l}.arg0")).unwrap_or_default();
            let test = Test::parse(params.text(&format!("api.filter.{l}.type")).unwrap_or("contains"))?;
            rows.retain(|row| match row {
                Value::Object(o) if field == "*" => o.values().any(|v| test.matches(v, arg)),
                Value::Object(o) => o.get(field).is_some_and(|v| test.matches(v, arg)),
                _ => false,
            });
        }
    }

    if params.enabled("api.columns.enable") {
        let cols: Vec<&str> = params
            .letters("api.columns.", "")
            .iter()
            .filter_map(|l| params.text(&format!("api.columns.{l}")))
            .collect();
        for row in rows.iter_mut().filter_map(Value::as_object_mut) {
            row.retain(|k, _| cols.contains(&k.as_str()));
        }
    }

    if params.enabled("api.sort.enable") {
        let mut keys = Vec::new();
        for l in params.letters("api.sort.", ".field") {
            let field = params.get(&format!("api.sort.{l}.field")).unwrap_or_default().to_owned();
            let method = params.text(&format!("api.sort.{l}.method")).unwrap_or("lexicographic");
            let method = SortBy::parse(method)?;
            keys.push((field, method, params.enabled(&format!("api.sort.{l}.reverse"))));
        }
        rows.sort_by(|a, b| {
            keys.iter().fold(Ordering::Equal, |acc, (field, method, reverse)| {
                acc.then_with(|| {
                    let o = method.compare(&text(&a[field.as_str()]), &text(&b[field.as_str()]));
                    if *reverse { o.reverse() } else { o }
                })
            })
        });
    }

    if params.enabled("api.chunk.enable") {
        let number = |key: &str| match params.text(key) {
            None => Ok(None),
            Some(v) => v.parse::<usize>().map(Some).map_err(|_| format!("“{key}” must be a whole number.")),
        };
        let start = number("api.chunk.start")?.unwrap_or(1).max(1);
        rows.drain(..(start - 1).min(rows.len()));
        if let Some(size) = number("api.chunk.size")? {
            rows.truncate(size);
        }
    }
    Ok(())
}

fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Reads the leading number, so "14M" is 14.
fn number(s: &str) -> Option<f64> {
    let end = s
        .char_indices()
        .find(|(i, c)| !(c.is_ascii_digit() || *c == '.' || (*i == 0 && *c == '-')))
        .map_or(s.len(), |(i, _)| i);
    s[..end].parse().ok()
}

/// Like `number`, with "unlimited" above everything.
fn amount(s: &str) -> Option<f64> {
    if s == "unlimited" { Some(f64::INFINITY) } else { number(s) }
}

enum Test {
    Contains,
    Begins,
    Eq,
    Number(fn(f64, f64) -> bool, bool),
}

impl Test {
    fn parse(name: &str) -> Result<Self, String> {
        Ok(match name {
            "contains" => Self::Contains,
            "begins" => Self::Begins,
            "eq" => Self::Eq,
            "==" => Self::Number(|a, b| a == b, false),
            "lt" => Self::Number(|a, b| a < b, false),
            "lt_equal" => Self::Number(|a, b| a <= b, false),
            "gt" => Self::Number(|a, b| a > b, false),
            "gt_equal" => Self::Number(|a, b| a >= b, false),
            "lt_handle_unlimited" => Self::Number(|a, b| a < b, true),
            "gt_handle_unlimited" => Self::Number(|a, b| a > b, true),
            _ => return Err(format!("Unknown filter type “{name}”.")),
        })
    }

    fn matches(&self, value: &Value, arg: &str) -> bool {
        let v = text(value);
        match self {
            Self::Contains => v.contains(arg),
            Self::Begins => v.starts_with(arg),
            Self::Eq => v == arg,
            Self::Number(cmp, unlimited) => {
                let n = if *unlimited { amount } else { number };
                matches!((n(&v), n(arg)), (Some(a), Some(b)) if cmp(a, b))
            }
        }
    }
}

enum SortBy {
    Text,
    Number,
    ZeroAsMax,
    Ipv4,
}

impl SortBy {
    fn parse(name: &str) -> Result<Self, String> {
        Ok(match name {
            "lexicographic" => Self::Text,
            "numeric" => Self::Number,
            "numeric_zero_as_max" => Self::ZeroAsMax,
            "ipv4" => Self::Ipv4,
            _ => return Err(format!("Unknown sort method “{name}”.")),
        })
    }

    fn compare(&self, a: &str, b: &str) -> Ordering {
        // "unlimited" sorts above every number. Undocumented.
        let n = |s: &str| amount(s).unwrap_or(0.0);
        let z = |s: &str| if n(s) == 0.0 { f64::INFINITY } else { n(s) };
        let ip = |s: &str| s.parse::<std::net::Ipv4Addr>().ok();
        match self {
            Self::Text => a.cmp(b),
            Self::Number => n(a).total_cmp(&n(b)),
            Self::ZeroAsMax => z(a).total_cmp(&z(b)),
            Self::Ipv4 => ip(a).cmp(&ip(b)),
        }
    }
}

/// An object from key/value pairs, for brevity in handlers.
pub fn object(pairs: impl IntoIterator<Item = (String, Value)>) -> Value {
    Value::Object(pairs.into_iter().collect::<Map<_, _>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(query: &[(&str, &str)]) -> Vec<String> {
        let p = Params::new(query.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        let mut r = ok(
            "listaccts",
            "OK",
            Some(json!({"acct": [
                {"user": "bob", "maxsub": 400, "ip": "10.0.0.10", "diskused": "9M"},
                {"user": "amy", "maxsub": "unlimited", "ip": "10.0.0.9", "diskused": "14M"},
                {"user": "cat", "maxsub": 0, "ip": "9.0.0.1", "diskused": "0M"},
            ]})),
            None,
        );
        apply_output_controls(&p, &mut r).unwrap();
        r["data"]["acct"].as_array().unwrap().iter().map(|a| a["user"].as_str().unwrap_or("-").to_owned()).collect()
    }

    #[test]
    fn filters() {
        let f = |t, v| {
            run(&[
                ("api.filter.enable", "1"),
                ("api.filter.a.field", "maxsub"),
                ("api.filter.a.type", t),
                ("api.filter.a.arg0", v),
            ])
        };
        assert_eq!(f("==", "400"), ["bob"]);
        assert_eq!(f("gt", "100"), ["bob"]);
        assert_eq!(f("gt_handle_unlimited", "100"), ["bob", "amy"]);
        assert_eq!(f("lt_equal", "400"), ["bob", "cat"]);
        assert_eq!(
            run(&[("api.filter.enable", "1"), ("api.filter.a.field", "*"), ("api.filter.a.arg0", "am")]),
            ["amy"]
        );
        assert_eq!(run(&[("api.filter.a.field", "user"), ("api.filter.a.arg0", "am")]).len(), 3, "needs enable");
    }

    #[test]
    fn sorts() {
        let s = |f, m| run(&[("api.sort.enable", "1"), ("api.sort.a.field", f), ("api.sort.a.method", m)]);
        assert_eq!(s("user", "lexicographic"), ["amy", "bob", "cat"]);
        assert_eq!(s("maxsub", "numeric"), ["cat", "bob", "amy"]);
        assert_eq!(s("diskused", "numeric_zero_as_max"), ["bob", "amy", "cat"]);
        assert_eq!(s("ip", "ipv4"), ["cat", "amy", "bob"]);
    }

    #[test]
    fn pages_and_columns() {
        assert_eq!(run(&[("api.chunk.enable", "1"), ("api.chunk.start", "2"), ("api.chunk.size", "1")]), ["amy"]);
        assert!(run(&[("api.chunk.enable", "1"), ("api.chunk.start", "9")]).is_empty());
        assert_eq!(run(&[("api.columns.enable", "1"), ("api.columns.a", "ip")]), ["-", "-", "-"]);
    }

    #[test]
    fn repeated_values() {
        let p = Params::new([("acl-0", "a"), ("acl-1", "b"), ("aclx", "c")].map(|(k, v)| (k.into(), v.into())));
        assert_eq!(p.list("acl"), ["a", "b"]);
    }
}
