//! DNS records with the field names of the older functions, in API 1 and API 2.

use panelkeel_api::Params;
use panelkeel_proto::dns::StoredRecord;
use serde_json::{Value, json};

/// The names of a record type's values in the older functions, in the order of the zone file.
fn fields(record_type: &str) -> &'static [&'static str] {
    match record_type {
        "A" | "AAAA" => &["address"],
        "CAA" => &["flag", "tag", "value"],
        "CNAME" => &["cname"],
        // “digest” is undocumented, but there is no DS record without one.
        "DS" => &["keyname", "algorithm", "digtype", "digest"],
        "MX" => &["preference", "exchange"],
        "NS" => &["nsdname"],
        "PTR" => &["ptrdname"],
        // “minimum” is undocumented too.
        "SOA" => &["mname", "rname", "serial", "refresh", "retry", "expire", "minimum"],
        "SRV" => &["priority", "weight", "port", "target"],
        _ => &[],
    }
}

/// A record as the older functions document it. Lines count from 1 here.
pub fn dumped(r: &StoredRecord) -> Value {
    let mut out = json!({
        "Line": r.line_index + 1, "class": "IN", "name": r.name, "ttl": r.ttl, "type": r.record_type,
    });
    for (field, text) in fields(&r.record_type).iter().zip(&r.data) {
        out[*field] = match *field {
            "digest" | "minimum" => continue,
            "flag" | "keyname" | "algorithm" | "digtype" | "preference" | "serial" | "refresh" | "retry" | "expire"
            | "priority" | "weight" | "port" => json!(text.parse::<u64>().unwrap_or_default()),
            // The documentation shows these two with the final period and the others without.
            "rname" | "ptrdname" => json!(text),
            _ if text == "." => json!(text),
            _ => json!(text.strip_suffix('.').unwrap_or(text)),
        };
    }
    match r.record_type.as_str() {
        "CNAME" => (out["flatten"], out["flatten_to"]) = (json!(0), json!("")),
        "SOA" => out["Lines"] = json!(r.lines),
        "TXT" => (out["txtdata"], out["unencoded"]) = (json!(r.data.concat()), json!(0)),
        _ => {}
    }
    out
}

/// Takes a record type's values from the parameters, and from `old` where they are missing.
pub fn values(p: &Params, record_type: &str, old: Option<&StoredRecord>) -> Result<Vec<String>, String> {
    let old = old.filter(|o| o.record_type == record_type);
    if record_type == "CNAME" && p.flag("flatten")? == Some(true) {
        return Err("Flattened CNAME records are not available.".into());
    }
    if record_type == "TXT" {
        return match (p.text("txtdata"), old) {
            (Some(text), _) => strings(text),
            // Bytes that are not text have been replaced on the way here, and must not be written back.
            (None, Some(o)) if o.data.iter().any(|t| t.contains('\u{fffd}')) => {
                Err("This TXT record is not plain text. Give a new “txtdata”.".into())
            }
            (None, Some(o)) => Ok(o.data.clone()),
            (None, None) => Err("The “txtdata” parameter is required.".into()),
        };
    }
    let known = fields(record_type);
    if known.is_empty() {
        return Err(format!("Records of the type “{}” are not supported.", record_type.escape_debug()));
    }
    known
        .iter()
        .enumerate()
        .map(|(i, name)| match (p.text(name), old.and_then(|o| o.data.get(i))) {
            (Some(new), _) => Ok(new.to_owned()),
            (None, Some(old)) => Ok(old.clone()),
            (None, None) => Err(format!("The “{name}” parameter is required for a {record_type} record.")),
        })
        .collect()
}

/// Splits `"one" "two"` into its strings. Text without quotes is one string,
/// which is undocumented: the documentation asks for quotes.
fn strings(text: &str) -> Result<Vec<String>, String> {
    let mut rest = text.trim();
    if !rest.starts_with('"') {
        return Ok(vec![text.to_owned()]);
    }
    let mut out = vec![];
    while let Some(quoted) = rest.strip_prefix('"') {
        let mut word = String::new();
        let mut letters = quoted.char_indices();
        let end = loop {
            match letters.next() {
                Some((i, '"')) => break i,
                Some((_, '\\')) => word.extend(letters.next().map(|(_, c)| c)),
                Some((_, c)) => word.push(c),
                None => return Err("The quotes in “txtdata” do not match.".into()),
            }
        };
        out.push(word);
        rest = quoted[end + 1..].trim_start();
    }
    if rest.is_empty() { Ok(out) } else { Err("The quotes in “txtdata” do not match.".into()) }
}

pub fn ttl(p: &Params, default: u32) -> Result<u32, String> {
    p.text("ttl").map_or(Ok(default), |t| t.parse().map_err(|_| "“ttl” must be a number of seconds.".into()))
}

pub fn class(p: &Params) -> Result<(), String> {
    if p.text("class").is_none_or(|c| c.eq_ignore_ascii_case("IN")) {
        Ok(())
    } else {
        Err("Only the class IN is supported.".into())
    }
}
