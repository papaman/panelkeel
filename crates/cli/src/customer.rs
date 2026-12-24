//! The commands `uapi` and `cpapi2`, which call an account's functions. Root may name any
//! account. Everyone else acts for the account they run as, which the broker
//! learns from the kernel.

use crate::{check_format, pair, print};
use anyhow::{Context, bail};
use panelkeel_api::Params;
use panelkeel_proto::customer::{Answer, Ask, Function, MAX_ANSWER, Refusal, TIME_LIMIT};
use panelkeel_proto::{Auth, DEFAULT_SOCKET, DEFAULT_USER_SOCKET, SocketBroker, read_message, write_message};
use panelkeel_uapi::{Response, api2, dispatch, wrap};
use serde_json::Value;
use std::io::Read;
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

const OPTIONS: &str = "[--user=NAME] [--output=yaml|json|jsonpretty] [--input=json] MODULE FUNCTION [key=value ...]
With --input=json, more parameters come as one JSON object from standard input.
Use that for passwords, because other users can see the arguments of a command.";

/// Lists become `key-0`, `key-1` and so on, and objects become JSON text.
fn from_json(text: &str) -> anyhow::Result<Vec<(String, String)>> {
    let plain = |v: &Value| match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        Value::Bool(b) => (*b as u8).to_string(),
        other => other.to_string(),
    };
    let all: serde_json::Map<String, Value> =
        serde_json::from_str(text).map_err(|_| anyhow::anyhow!("standard input is not a JSON object"))?;
    let mut pairs = Vec::new();
    for (key, value) in all {
        match value {
            Value::Array(list) => pairs.extend(list.iter().enumerate().map(|(n, v)| (format!("{key}-{n}"), plain(v)))),
            other => pairs.push((key, plain(&other))),
        }
    }
    Ok(pairs)
}

/// Runs `uapi`, or `cpapi2` for the older API 2.
pub fn main(older: bool) -> anyhow::Result<()> {
    let usage = format!("Usage: {} {OPTIONS}", if older { "cpapi2" } else { "uapi" });
    let (mut output, mut user, mut names, mut pairs) = ("yaml".to_owned(), None, Vec::new(), Vec::new());
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if names.len() == 2 {
            pairs.push(pair(&arg)?);
        } else if let Some(format) = arg.strip_prefix("--output=") {
            output = format.into();
        } else if let Some(name) = arg.strip_prefix("--user=") {
            user = Some(name.to_owned());
        } else if arg == "--user" {
            user = Some(args.next().context("name a user after --user")?);
        } else if arg == "--input=json" {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text)?;
            pairs.extend(from_json(&text)?);
        } else if arg == "--help" {
            println!("{usage}");
            return Ok(());
        } else if arg.starts_with('-') {
            bail!("unknown option “{arg}”, see --help");
        } else {
            names.push(arg);
        }
    }
    check_format(&output)?;
    let [module, function] = names.as_slice() else { bail!("{usage}") };

    let command = if older { "cpapi2" } else { "uapi" };
    let answer = if rustix::process::geteuid().is_root() {
        let user = user.context("name the account with --user=NAME")?;
        let params = Params::new(pairs);
        let broker = SocketBroker(socket("PANELKEEL_SOCKET", DEFAULT_SOCKET));
        let _request = panelkeel_log::enter(panelkeel_log::Context::new(&format!("{command} {module} {function}")));
        let run = if older { api2::dispatch } else { dispatch };
        match run(module, function, &user, &params, &|| Auth::LocalRoot, &broker) {
            Response::AccessDenied => bail!("access denied"),
            Response::Answer(answer) => answer,
        }
    } else {
        let me = ask(&Ask::WhoAmI)?;
        if user.is_some_and(|u| me != u) {
            bail!("only root can act for another account");
        }
        ask(&Ask::Function(Function { older, module: module.clone(), function: function.clone(), params: pairs }))?
    };
    if older { print(&answer, &output) } else { print(&wrap(module, function, answer), &output) }
}

fn socket(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

/// Asks the broker as the user that runs this command. Waits while the same
/// user has too many other requests open, as pages with several parts do.
fn ask(question: &Ask) -> anyhow::Result<Value> {
    let start = Instant::now();
    loop {
        let stream = UnixStream::connect(socket("PANELKEEL_USER_SOCKET", DEFAULT_USER_SOCKET))?;
        stream.set_read_timeout(Some(TIME_LIMIT + Duration::from_secs(10)))?;
        // A busy broker answers without reading, and then this can fail.
        let sent = write_message(&stream, question);
        match read_message::<Answer>(&stream, MAX_ANSWER) {
            Ok(Ok(answer)) => return Ok(answer),
            Ok(Err(Refusal::Busy)) if start.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Ok(Err(Refusal::Busy)) => bail!("too many other requests are open"),
            Ok(Err(Refusal::AccessDenied)) => bail!("only active hosting accounts can use this command"),
            Ok(Err(Refusal::Failed(why))) => bail!(why),
            Err(e) => return Err(sent.err().unwrap_or(e)).context("asking the panel"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_input() {
        let pairs = from_json(r#"{"a": "x", "b": 1, "c": ["y", "z"], "d": {"e": true}, "f": true}"#).unwrap();
        let expected = [("a", "x"), ("b", "1"), ("c-0", "y"), ("c-1", "z"), ("d", r#"{"e":true}"#), ("f", "1")];
        assert_eq!(pairs, expected.map(|(k, v)| (k.to_owned(), v.to_owned())));
        assert!(from_json("[1]").is_err());
    }
}
