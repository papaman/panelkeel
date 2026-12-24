//! `panelkeel-scripts`: runs the script whose name it was called by, through a link, or its first argument.

use panelkeel_cli::scripts;
use panelkeel_proto::{DEFAULT_SOCKET, SocketBroker};
use std::process::ExitCode;

const OWN_NAME: &str = "panelkeel-scripts";

fn main() -> ExitCode {
    // Arguments that are not UTF-8 cannot be right for any script.
    let mut args = Vec::new();
    for arg in std::env::args_os() {
        let Ok(arg) = arg.into_string() else {
            eprintln!("An argument is not valid UTF-8.");
            return ExitCode::FAILURE;
        };
        args.push(arg);
    }
    let mut args = args.into_iter();
    let called = args.next().unwrap_or_default();
    let mut name = called.rsplit('/').next().unwrap_or_default().to_owned();
    if name == OWN_NAME {
        name = args.next().unwrap_or_default();
        if name.is_empty() || name == "--list" {
            // The setup makes a link for each of these.
            scripts::paths().iter().for_each(|p| println!("{p}"));
            return ExitCode::SUCCESS;
        }
    }
    let socket = std::env::var("PANELKEEL_SOCKET").unwrap_or_else(|_| DEFAULT_SOCKET.into());
    let _request = panelkeel_log::enter(panelkeel_log::Context::new(&name));
    match scripts::run(&name, args.collect(), &SocketBroker(socket)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}
