//! `api.filter`, `api.sort` and `api.paginate` of UAPI. The names and the set
//! of tests differ from API 1. UAPI documents no `api.columns`.

use crate::{Params, SortBy, amount, number, text};
use serde_json::{Map, Value, json};

/// The size of a page if none is given. Undocumented; the documentation's
/// example shows 100.
const PAGE: usize = 100;

/// Changes `data` if it is a list, and describes the page in `metadata`. The
/// order is undocumented; only this one gives complete pages in sorted order.
pub fn apply_output_controls(
    params: &Params,
    data: &mut Value,
    metadata: &mut Map<String, Value>,
) -> Result<(), String> {
    let Some(rows) = data.as_array_mut() else { return Ok(()) };

    if params.enabled("api.filter") {
        let column = params.required("api.filter_column")?;
        let test = Test::parse(
            params.text("api.filter_type").unwrap_or("contains"),
            params.get("api.filter_term").unwrap_or_default(),
        )?;
        rows.retain(|row| test.matches(row.get(column).unwrap_or(&Value::Null)));
    }

    if params.enabled("api.sort") {
        let column = params.required("api.sort_column")?;
        let method = SortBy::parse(params.text("api.sort_method").unwrap_or("lexicographic"))?;
        let reverse = params.enabled("api.sort_reverse");
        let key = |row: &Value| row.get(column).map(text).unwrap_or_default();
        rows.sort_by(|a, b| {
            let order = method.compare(&key(a), &key(b));
            if reverse { order.reverse() } else { order }
        });
    }

    if params.enabled("api.paginate") {
        let number = |key: &str| match params.text(key) {
            None => Ok(None),
            Some(v) => v.parse::<usize>().map(Some).map_err(|_| format!("“{key}” must be a whole number.")),
        };
        let total = rows.len();
        let size = number("api.paginate_size")?.unwrap_or(PAGE).max(1);
        // Undocumented: a page wins over a start.
        let start = match (number("api.paginate_page")?, number("api.paginate_start")?) {
            (Some(page), _) => page.saturating_sub(1).saturating_mul(size).saturating_add(1),
            (None, Some(start)) => start.max(1),
            (None, None) => 1,
        };
        rows.drain(..(start - 1).min(total));
        rows.truncate(size);
        metadata.insert(
            "paginate".into(),
            json!({
                "total_pages": total.div_ceil(size), "total_results": total, "results_per_page": size,
                "current_page": (start - 1) / size + 1, "start_result": start,
            }),
        );
    }
    Ok(())
}

pub(crate) enum Test {
    /// Text at any place, at the begin, or at the end. Without regard to case.
    Text(fn(&str, &str) -> bool, String),
    Matches(regex::Regex),
    Equal(bool, String),
    Number(fn(f64, f64) -> bool, fn(&str) -> Option<f64>, String),
    Defined(bool),
}

impl Test {
    pub(crate) fn parse(name: &str, term: &str) -> Result<Self, String> {
        let term = term.to_owned();
        let lower = term.to_lowercase();
        Ok(match name {
            "contains" => Self::Text(|v, t| v.contains(t), lower),
            "begins" => Self::Text(|v, t| v.starts_with(t), lower),
            "ends" => Self::Text(|v, t| v.ends_with(t), lower),
            "matches" => Self::Matches(
                regex::RegexBuilder::new(&term)
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|_| "The filter's term is not a valid regular expression.".to_owned())?,
            ),
            "eq" => Self::Equal(true, term),
            "ne" => Self::Equal(false, term),
            "lt" => Self::Number(|a, b| a < b, number, term),
            "lt_handle_unlimited" => Self::Number(|a, b| a < b, amount, term),
            "gt" => Self::Number(|a, b| a > b, number, term),
            "gt_handle_unlimited" => Self::Number(|a, b| a > b, amount, term),
            "defined" => Self::Defined(true),
            "undefined" => Self::Defined(false),
            _ => return Err(format!("Unknown filter type “{name}”.")),
        })
    }

    pub(crate) fn matches(&self, value: &Value) -> bool {
        let v = text(value);
        match self {
            Self::Text(test, term) => test(&v.to_lowercase(), term),
            Self::Matches(pattern) => pattern.is_match(&v),
            // Documented for numbers. Other values are compared as text.
            Self::Equal(wanted, term) => {
                let equal = match (v.parse::<f64>(), term.parse::<f64>()) {
                    (Ok(a), Ok(b)) => a == b,
                    _ => v == *term,
                };
                equal == *wanted
            }
            Self::Number(test, read, term) => matches!((read(&v), read(term)), (Some(a), Some(b)) if test(a, b)),
            Self::Defined(wanted) => value.is_null() != *wanted,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(query: &[(&str, &str)]) -> Result<(Vec<String>, Value), String> {
        let mut data = json!([
            {"user": "Bob", "max": 400, "ip": "10.0.0.10"},
            {"user": "amy", "max": "unlimited", "ip": "10.0.0.9"},
            {"user": "cat", "max": 0, "ip": null},
        ]);
        let mut metadata = Map::new();
        let params = Params::new(query.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        apply_output_controls(&params, &mut data, &mut metadata)?;
        let users = data.as_array().unwrap().iter().map(|r| r["user"].as_str().unwrap().to_owned()).collect();
        Ok((users, Value::Object(metadata)))
    }

    #[test]
    fn filters() {
        let f = |column, kind, term| {
            let query = [
                ("api.filter", "1"),
                ("api.filter_column", column),
                ("api.filter_type", kind),
                ("api.filter_term", term),
            ];
            run(&query).unwrap().0
        };
        assert_eq!(f("user", "", "B"), ["Bob"], "contains is the default, and ignores case");
        assert_eq!(f("user", "begins", "BO"), ["Bob"]);
        assert_eq!(f("user", "ends", "T"), ["cat"]);
        assert_eq!(f("user", "matches", "^(amy|cat)$"), ["amy", "cat"]);
        assert_eq!(f("max", "eq", "400"), ["Bob"]);
        assert_eq!(f("max", "ne", "400"), ["amy", "cat"]);
        assert_eq!(f("max", "lt", "500"), ["Bob", "cat"]);
        assert_eq!(f("max", "gt", "0"), ["Bob"]);
        assert_eq!(f("max", "gt_handle_unlimited", "0"), ["Bob", "amy"]);
        assert_eq!(f("max", "lt_handle_unlimited", "unlimited"), ["Bob", "cat"]);
        assert_eq!(f("ip", "defined", ""), ["Bob", "amy"]);
        assert_eq!(f("ip", "undefined", ""), ["cat"]);
        assert_eq!(f("missing", "undefined", "").len(), 3);
        for (kind, term) in [("matches", "("), ("nonsense", "x")] {
            assert!(
                run(&[
                    ("api.filter", "1"),
                    ("api.filter_column", "user"),
                    ("api.filter_type", kind),
                    ("api.filter_term", term)
                ])
                .is_err()
            );
        }
        assert_eq!(run(&[("api.filter_column", "user"), ("api.filter_term", "amy")]).unwrap().0.len(), 3);
    }

    #[test]
    fn sorts() {
        let s = |column, method, reverse| {
            let query = [
                ("api.sort", "1"),
                ("api.sort_column", column),
                ("api.sort_method", method),
                ("api.sort_reverse", reverse),
            ];
            run(&query).unwrap().0
        };
        assert_eq!(s("user", "", "0"), ["Bob", "amy", "cat"]);
        assert_eq!(s("max", "numeric", "0"), ["cat", "Bob", "amy"]);
        assert_eq!(s("max", "numeric", "1"), ["amy", "Bob", "cat"]);
        assert_eq!(s("ip", "ipv4", "0"), ["cat", "amy", "Bob"]);
    }

    #[test]
    fn pages() {
        let (users, metadata) =
            run(&[("api.paginate", "1"), ("api.paginate_size", "2"), ("api.paginate_page", "2")]).unwrap();
        assert_eq!(users, ["cat"]);
        assert_eq!(
            metadata["paginate"],
            json!({"total_pages": 2, "total_results": 3, "current_page": 2, "results_per_page": 2, "start_result": 3})
        );
        assert_eq!(run(&[("api.paginate", "1"), ("api.paginate_start", "2")]).unwrap().0, ["amy", "cat"]);
        let huge = usize::MAX.to_string();
        assert!(run(&[("api.paginate", "1"), ("api.paginate_page", &huge)]).unwrap().0.is_empty());
        assert!(run(&[("api.paginate", "1"), ("api.paginate_page", "x")]).is_err());
    }
}
