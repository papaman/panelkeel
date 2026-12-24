//! `api2_filter`, `api2_sort`, `api2_paginate` and `api2_columns` of the older API 2.

use crate::uapi::Test;
use crate::{Params, SortBy, text};
use serde_json::{Map, Value, json};

/// The size of a page if none is given. Undocumented; the documentation's example shows 100.
const PAGE: usize = 100;

const CONTROLS: &[&str] = &[
    "api2_columns",
    "api2_filter",
    "api2_filter_column",
    "api2_filter_term",
    "api2_filter_type",
    "api2_paginate",
    "api2_paginate_page",
    "api2_paginate_size",
    "api2_paginate_start",
    "api2_sort",
    "api2_sort_column",
    "api2_sort_method",
    "api2_sort_reverse",
];

/// Changes the rows, and adds to `result` what the documentation shows beside
/// them. Columns come last, so that a call can sort by one that it does not show.
pub fn apply_output_controls(
    params: &Params,
    rows: &mut Vec<Value>,
    result: &mut Map<String, Value>,
) -> Result<(), String> {
    if params.enabled("api2_filter") {
        // More filters have the same number at the end of their names. A row must pass all of them.
        let mut tests = Vec::new();
        for (key, column) in params.iter() {
            let Some(end) = key.strip_prefix("api2_filter_column") else { continue };
            tests.push((
                column,
                Test::parse(
                    params.text(&format!("api2_filter_type{end}")).unwrap_or("contains"),
                    params.get(&format!("api2_filter_term{end}")).unwrap_or_default(),
                )?,
            ));
        }
        if tests.is_empty() {
            params.required("api2_filter_column")?;
        }
        result.insert("records_before_filter".into(), json!(rows.len()));
        rows.retain(|row| tests.iter().all(|(column, test)| test.matches(row.get(column).unwrap_or(&Value::Null))));
    }

    // An example has `api2_sort` without a column, and changes nothing.
    if let Some(column) = params.text("api2_sort_column").filter(|_| params.enabled("api2_sort")) {
        let method = SortBy::parse(params.text("api2_sort_method").unwrap_or("lexicographic"))?;
        let reverse = params.enabled("api2_sort_reverse");
        let key = |row: &Value| row.get(column).map(text).unwrap_or_default();
        rows.sort_by(|a, b| {
            let order = method.compare(&key(a), &key(b));
            if reverse { order.reverse() } else { order }
        });
    }

    if params.enabled("api2_paginate") {
        let number = |key: &str, default: usize| match params.text(key) {
            None => Ok(default),
            Some(v) => v.parse::<usize>().map(|n| n.max(1)).map_err(|_| format!("“{key}” must be a whole number.")),
        };
        let total = rows.len();
        let (size, page) = (number("api2_paginate_size", PAGE)?, number("api2_paginate_page", 1)?);
        // Documented: pages count from the start, so page 2 of 10 after a start of 5 begins at 15.
        let start = number("api2_paginate_start", 1)?.saturating_add((page - 1).saturating_mul(size));
        rows.drain(..(start - 1).min(total));
        rows.truncate(size);
        result.insert(
            "paginate".into(),
            json!({
                "total_pages": total.div_ceil(size), "total_results": total, "results_per_page": size,
                "current_page": (start - 1) / size + 1, "start_result": start,
            }),
        );
    }

    if params.enabled("api2_columns") {
        let letters = params.letters("api2_columns_", "");
        let shown: Vec<&str> = letters.iter().filter_map(|l| params.text(&format!("api2_columns_{l}"))).collect();
        for row in rows.iter_mut().filter_map(Value::as_object_mut) {
            row.retain(|name, _| shown.contains(&name.as_str()));
        }
    }
    Ok(())
}

/// Names that begin like a control and are none.
pub fn unknown(params: &Params) -> Vec<&str> {
    let digits = |t: &str| t.strip_prefix('_').is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    let known = |key: &str| {
        let numbered = ["api2_filter_column", "api2_filter_term", "api2_filter_type"];
        CONTROLS.contains(&key)
            || numbered.iter().any(|n| key.strip_prefix(n).is_some_and(digits))
            || key
                .strip_prefix("api2_columns_")
                .is_some_and(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_lowercase()))
    };
    params.keys().filter(|k| k.starts_with("api2_") && !known(k)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(query: &[(&str, &str)]) -> Result<(Vec<Value>, Value), String> {
        let mut rows: Vec<Value> =
            (1..=30).map(|n| json!({ "n": n, "name": format!("box{n}"), "even": n % 2 == 0 })).collect();
        let mut result = Map::new();
        let params = Params::new(query.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        apply_output_controls(&params, &mut rows, &mut result)?;
        Ok((rows, Value::Object(result)))
    }

    #[test]
    fn filters() {
        let one = [("api2_filter", "1"), ("api2_filter_column", "name"), ("api2_filter_term", "BOX1")];
        let (rows, result) = run(&one).unwrap();
        assert_eq!((rows.len(), &result["records_before_filter"]), (11, &json!(30)));
        let second = [("api2_filter_column_1", "n"), ("api2_filter_type_1", "lt"), ("api2_filter_term_1", "15")];
        assert_eq!(run(&[&one[..], &second].concat()).unwrap().0.len(), 6);
        assert!(run(&[("api2_filter", "1")]).is_err());
        assert_eq!(run(&one[1..]).unwrap().1, json!({}), "only if it is enabled");
    }

    #[test]
    fn sorts_and_shows_columns() {
        let sort = [
            ("api2_sort", "1"),
            ("api2_sort_column", "n"),
            ("api2_sort_method", "numeric"),
            ("api2_sort_reverse", "1"),
            ("api2_columns", "1"),
            ("api2_columns_a", "name"),
        ];
        assert_eq!(run(&sort).unwrap().0[0], json!({ "name": "box30" }));
        assert_eq!(run(&sort[..1]).unwrap().0.len(), 30);
    }

    #[test]
    fn pages_like_the_documented_example() {
        let first = [("api2_paginate", "1"), ("api2_paginate_start", "5"), ("api2_paginate_size", "10")];
        let ends = |query: &[(&str, &str)]| {
            let rows = run(query).unwrap().0;
            (rows[0]["n"].as_u64().unwrap(), rows.last().unwrap()["n"].as_u64().unwrap())
        };
        assert_eq!(ends(&first), (5, 14));
        assert_eq!(ends(&[&first[..], &[("api2_paginate_page", "2")]].concat()), (15, 24));
        let huge = usize::MAX.to_string();
        let far = [("api2_paginate", "1"), ("api2_paginate_page", &huge), ("api2_paginate_start", &huge)];
        assert!(run(&far).unwrap().0.is_empty());
    }

    #[test]
    fn unknown_controls() {
        let names = ["api2_sort", "api2_columns_b", "api2_filter_term_2", "api2_filter_termx", "api2_limit", "user"];
        let params = Params::new(names.map(|n| (n.to_owned(), "1".to_owned())));
        assert_eq!(unknown(&params), ["api2_filter_termx", "api2_limit"]);
    }
}
