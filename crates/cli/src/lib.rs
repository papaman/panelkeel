//! What the commands share: `key=value` arguments and output formats.

pub mod customer;
pub mod scripts;

pub mod jobs;

use anyhow::{Context, bail};
use percent_encoding::percent_decode_str;
use serde_json::Value;

/// Splits `key=value`. Both sides may be percent-encoded, as documented.
pub fn pair(arg: &str) -> anyhow::Result<(String, String)> {
    let (k, v) = arg.split_once('=').with_context(|| format!("“{arg}” is not a key=value pair"))?;
    let decode = |s| percent_decode_str(s).decode_utf8().map(|t| t.into_owned());
    Ok((decode(k)?, decode(v)?))
}

pub fn print(answer: &Value, format: &str) -> anyhow::Result<()> {
    match format {
        "json" => println!("{answer}"),
        "jsonpretty" => println!("{answer:#}"),
        "yaml" => print!("---\n{}", serde_yaml_ng::to_string(answer)?),
        other => bail!("unknown output format “{other}”"),
    }
    Ok(())
}

/// Refuses an unknown format before anything runs.
pub fn check_format(format: &str) -> anyhow::Result<()> {
    if !["yaml", "json", "jsonpretty"].contains(&format) {
        bail!("unknown output format “{format}”");
    }
    Ok(())
}

/// Parameters as a JSON object on standard input, where no other user sees them.
/// Undocumented for more than plain values.
pub fn standard_input() -> anyhow::Result<Vec<(String, String)>> {
    let given: serde_json::Map<String, Value> =
        serde_json::from_reader(std::io::stdin()).context("standard input is not a JSON object")?;
    given
        .into_iter()
        .map(|(k, v)| match v {
            Value::String(s) => Ok((k, s)),
            Value::Number(n) => Ok((k, n.to_string())),
            _ => bail!("“{k}” must be a text or a number"),
        })
        .collect()
}
