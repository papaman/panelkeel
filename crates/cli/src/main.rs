//! `whmapi1`: calls API 1 functions from the command line as root.

use anyhow::{Context, bail};
use panelkeel_admin::{Response, dispatch};
use panelkeel_api::Params;
use panelkeel_cli::{check_format, pair, print, standard_input};
use panelkeel_proto::{Auth, SocketBroker};

fn main() -> anyhow::Result<()> {
    let mut output = "yaml".to_owned();
    let mut function = None;
    let mut pairs = Vec::new();
    for arg in std::env::args().skip(1) {
        if let Some(format) = arg.strip_prefix("--output=") {
            output = format.into();
        } else if arg == "--input=json" {
            pairs.extend(standard_input()?);
        } else if arg == "--help" {
            println!("Usage: whmapi1 [--output=yaml|json|jsonpretty] [--input=json] FUNCTION [key=value ...]");
            println!("With --input=json, more parameters come as a JSON object from standard input.");
            println!("Use it for passwords: other users of the server can see a command's arguments.");
            return Ok(());
        } else if function.is_none() && !arg.starts_with('-') {
            function = Some(arg);
        } else {
            pairs.push(pair(&arg)?);
        }
    }
    check_format(&output)?;
    let function = function.context("name a function, or use --help")?;
    let socket = std::env::var("PANELKEEL_SOCKET").unwrap_or_else(|_| panelkeel_proto::DEFAULT_SOCKET.into());
    let _request = panelkeel_log::enter(panelkeel_log::Context::new(&format!("whmapi1 {function}")));
    match dispatch(&function, &Params::new(pairs), &|| Auth::LocalRoot, &SocketBroker(socket)) {
        Response::AccessDenied => bail!("whmapi1 must run as root"),
        Response::Answer(a) => print(&a, &output),
    }
}
