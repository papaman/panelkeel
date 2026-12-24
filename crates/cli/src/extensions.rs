//! The commands that register hooks and plugins, for root. One program: the
//! name it is called by says which command it is.

mod hooks;
mod plugins;

use anyhow::{Context, bail};
use panelkeel_proto::{Auth, Broker, Failure, Op, Reply, Request, SocketBroker};
use std::collections::BTreeMap;
use std::path::Path;

/// Said by every one of these commands. Installers may look for it.
const ROOT_ONLY: &str = "This script may only be executed by root";

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args();
    let called = args.next().unwrap_or_default();
    let args: Vec<String> = args.collect();
    let name = Path::new(&called).file_name().and_then(|n| n.to_str()).unwrap_or_default().to_owned();
    if !rustix::process::geteuid().is_root() {
        bail!(ROOT_ONLY);
    }
    let _request = panelkeel_log::enter(panelkeel_log::Context::new(&name));
    match name.as_str() {
        "manage_hooks" => hooks::manage(&args),
        "hook" => hooks::raise(&args),
        "install_plugin" => plugins::install(&args),
        "uninstall_plugin" => plugins::uninstall(&args),
        "register_appconfig" => plugins::register(&args),
        "unregister_appconfig" => plugins::unregister(&args),
        "is_registered_with_appconfig" => plugins::is_registered(&args),
        "show_appconfig" => plugins::show(),
        _ => bail!(
            "call this program by the name of one of its commands: manage_hooks, hook, install_plugin, \
             uninstall_plugin, register_appconfig, unregister_appconfig, is_registered_with_appconfig, show_appconfig"
        ),
    }
}

fn call(op: Op) -> anyhow::Result<Reply> {
    let socket = std::env::var("PANELKEEL_SOCKET").unwrap_or_else(|_| panelkeel_proto::DEFAULT_SOCKET.into());
    match SocketBroker(socket).call(Request { auth: Auth::LocalRoot, op }).context("the panel does not answer")? {
        Ok(reply) => Ok(reply),
        Err(Failure::Rejected(why)) => bail!(why),
        Err(_) => bail!(ROOT_ONLY),
    }
}

/// Words, and options as `--name value` or `--name=value`.
struct Arguments {
    words: Vec<String>,
    options: BTreeMap<String, String>,
}

impl Arguments {
    /// `known` are the options with a value, `flags` those that may stand alone.
    fn read(args: &[String], known: &[&str], flags: &[&str]) -> anyhow::Result<Self> {
        let mut read = Self { words: vec![], options: BTreeMap::new() };
        let mut args = args.iter().peekable();
        while let Some(arg) = args.next() {
            let Some(option) = arg.strip_prefix("--") else {
                read.words.push(arg.clone());
                continue;
            };
            let (name, value) = option.split_once('=').map_or((option, None), |(n, v)| (n, Some(v.to_owned())));
            let value = if flags.contains(&name) {
                // Documented both as `--manual` and as `--manual 1`.
                value.or_else(|| args.next_if(|a| *a == "0" || *a == "1").cloned()).unwrap_or_else(|| "1".into())
            } else if known.contains(&name) {
                value.or_else(|| args.next().cloned()).with_context(|| format!("--{name} needs a value"))?
            } else {
                bail!("there is no option --{name}");
            };
            read.options.insert(name.into(), value);
        }
        Ok(read)
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.options.get(name).map(String::as_str)
    }

    fn flag(&self, name: &str) -> bool {
        self.get(name).is_some_and(|v| v != "0")
    }

    fn required(&self, name: &str) -> anyhow::Result<String> {
        self.get(name).filter(|v| !v.is_empty()).map(Into::into).with_context(|| format!("--{name} is required"))
    }
}
