//! The commands that install plugins and register applications.

use crate::{Arguments, call};
use anyhow::{Context, bail};
use panelkeel_proto::accounts::{self, Enhancement};
use panelkeel_proto::plugins::{Application, Blob, Group, Icon, Item, Link, Op, Reply};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use serde::Deserialize;
use serde_json::Value;
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const LIST: &str = "install.json";
const LONGEST_FILE: u64 = 1 << 20;

fn op(op: Op) -> anyhow::Result<Reply> {
    match call(AnyOp::Plugins(op))? {
        AnyReply::Plugins(r) => Ok(r),
        _ => bail!("the panel sent an unexpected answer"),
    }
}

fn changed(op_: Op) -> anyhow::Result<()> {
    let Reply::Changed(notes) = op(op_)? else { bail!("the panel sent an unexpected answer") };
    notes.iter().for_each(|n| println!("warn: {n}"));
    Ok(())
}

/// Where the list and the icons of a plugin are. An archive is never unpacked:
/// one file at a time is read, so nothing in it can choose where it lands.
enum Source {
    Folder(PathBuf),
    /// The path, the program that reads it, and the folder in it with the list.
    Archive(PathBuf, Tool, String),
}

#[derive(Clone, Copy)]
enum Tool {
    /// With the option for the compression.
    Tar(&'static str),
    Zip,
}

impl Tool {
    fn of(path: &Path) -> anyhow::Result<Self> {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_ascii_lowercase();
        let ends = |all: &[&str]| all.iter().any(|e| name.ends_with(e));
        Ok(match () {
            _ if ends(&[".tar.gz", ".tgz"]) => Self::Tar("-z"),
            // The documentation has both spellings, and tools write the third.
            _ if ends(&[".bzip2", ".bzip", ".bz2"]) => Self::Tar("-j"),
            _ if ends(&[".zip"]) => Self::Zip,
            _ => bail!("“{}” is neither a folder nor a .tar.gz, .bz2 or .zip file", path.display()),
        })
    }

    fn list(self, path: &Path) -> anyhow::Result<Vec<String>> {
        let mut command = match self {
            Self::Tar(how) => program("tar", &[how, "-t", "-f"], path),
            Self::Zip => program("unzip", &["-Z1", "--"], path),
        };
        Ok(String::from_utf8_lossy(&output(&mut command)?).lines().map(Into::into).collect())
    }

    fn read(self, path: &Path, name: &str) -> anyhow::Result<Vec<u8>> {
        // Both would take these for a pattern.
        if name.contains(['*', '?', '[', '\\']) {
            bail!("the name “{name}” is not supported");
        }
        let mut command = match self {
            Self::Tar(how) => program("tar", &[how, "-x", "-O", "-f"], path),
            Self::Zip => program("unzip", &["-p", "--"], path),
        };
        if matches!(self, Self::Tar(_)) {
            command.arg("--");
        }
        output(command.arg(name))
    }
}

fn program(name: &str, args: &[&str], path: &Path) -> Command {
    let mut command = Command::new(name);
    command.args(args).arg(path);
    command
}

fn output(command: &mut Command) -> anyhow::Result<Vec<u8>> {
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).spawn()?;
    let mut all = vec![];
    child.stdout.take().context("no output")?.take(LONGEST_FILE + 1).read_to_end(&mut all)?;
    if all.len() as u64 > LONGEST_FILE {
        let _ = child.kill();
        let _ = child.wait();
        bail!("a file in the archive is too long");
    }
    if !child.wait()?.success() {
        bail!("the archive cannot be read");
    }
    Ok(all)
}

impl Source {
    fn open(path: &str) -> anyhow::Result<Self> {
        // An absolute path cannot be taken for an option.
        let path = fs::canonicalize(path).with_context(|| format!("“{path}” cannot be read"))?;
        if path.is_dir() {
            return Ok(Self::Folder(path));
        }
        let tool = Tool::of(&path)?;
        let files = tool.list(&path)?;
        let depth = |f: &&String| f.matches('/').count();
        let found = files.iter().filter(|f| f.rsplit('/').next() == Some(LIST)).min_by_key(depth);
        let found = found.with_context(|| format!("there is no {LIST} in this plugin"))?;
        let folder = found.strip_suffix(LIST).unwrap_or_default().to_owned();
        Ok(Self::Archive(path, tool, folder))
    }

    fn read(&self, name: &str) -> anyhow::Result<Vec<u8>> {
        match self {
            Self::Archive(path, tool, folder) => tool.read(path, &format!("{folder}{name}")),
            Self::Folder(folder) => {
                // Not a link: whoever made the plugin could show a file of root as its icon.
                let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
                let from =
                    fs::OpenOptions::new().read(true).custom_flags(flags.bits() as i32).open(folder.join(name))?;
                let about = from.metadata()?;
                if !about.is_file() || about.len() > LONGEST_FILE {
                    bail!("this is not a file, or it is too long");
                }
                let mut all = vec![];
                from.take(LONGEST_FILE).read_to_end(&mut all)?;
                Ok(all)
            }
        }
    }

    /// Documented: the SVG counts where a plugin has both.
    fn icon(&self, name: &str) -> anyhow::Result<Icon> {
        if name.contains('/') || name.starts_with('.') {
            bail!("the name of a picture has no folder");
        }
        let stem = name.rsplit_once('.').map_or(name, |(s, _)| s);
        for (end, kind) in [("svg", "image/svg+xml"), ("png", "image/png")] {
            if let Ok(content) = self.read(&format!("{stem}.{end}"))
                && !content.is_empty()
            {
                return Ok(Icon { kind: kind.into(), content: Blob(content) });
            }
        }
        bail!("there is no file {stem}.svg or {stem}.png")
    }
}

/// A row of the list, as documented. Numbers may be texts.
#[derive(Deserialize)]
struct Row {
    #[serde(rename = "type")]
    kind: String,
    name: Option<String>,
    id: Option<String>,
    icon: Option<String>,
    order: Option<Value>,
    uri: Option<String>,
    group_id: Option<String>,
    target: Option<String>,
    featuremanager: Option<Value>,
    feature: Option<String>,
    description: Option<String>,
    key: Option<String>,
    implements: Option<String>,
}

fn number(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| value.as_str()?.trim().parse().ok())
}

/// What a plugin's list has.
#[derive(Default)]
struct Contents {
    items: Vec<Item>,
    /// Account enhancements, which administrators give to accounts by name.
    enhancements: Vec<Enhancement>,
    /// What has no effect.
    notes: Vec<String>,
}

fn contents(source: &Source) -> anyhow::Result<Contents> {
    let text = source.read(LIST).with_context(|| format!("there is no readable {LIST} in this plugin"))?;
    // The message names the line, which helps with a forgotten comma.
    let rows: Vec<Row> = serde_json::from_slice(&text).with_context(|| format!("{LIST} is not valid"))?;
    let Contents { mut items, mut enhancements, mut notes } = Contents::default();
    for (n, row) in rows.into_iter().enumerate() {
        let which = row.id.clone().unwrap_or_else(|| format!("number {}", n + 1));
        let need = |value: Option<String>, name: &str| {
            value.filter(|v| !v.is_empty()).with_context(|| format!("“{name}” is missing in the item {which}"))
        };
        let order = || {
            let value = row.order.as_ref().and_then(number);
            value.with_context(|| format!("“order” is missing or not a number in the item {which}"))
        };
        if row.implements.is_some() {
            notes.push(format!("“implements” of {which} has no effect"));
        }
        let _ = row.key;
        match row.kind.as_str() {
            "group" => {
                items.push(Item::Group(Group {
                    order: order()?,
                    id: need(row.id, "id")?,
                    name: need(row.name, "name")?,
                }));
            }
            "link" => {
                let order = order()?;
                let icon = source.icon(&need(row.icon, "icon")?);
                let (id, name) = (need(row.id, "id")?, need(row.name, "name")?);
                items.push(Item::Link(Link {
                    order,
                    group: need(row.group_id, "group_id")?,
                    uri: need(row.uri, "uri")?,
                    target: row.target.filter(|t| !t.is_empty()),
                    description: row.description.unwrap_or_else(|| name.clone()),
                    feature: row.feature.unwrap_or_else(|| id.clone()),
                    listed: row.featuremanager.as_ref().and_then(number) != Some(0),
                    icon: icon.map_err(|e| notes.push(format!("{id} has no icon: {e:#}"))).ok(),
                    id,
                    name,
                }));
            }
            "account_enhancement" => {
                enhancements.push(Enhancement { name: need(row.name, "name")?, id: need(row.id, "id")? });
            }
            other => bail!("the item {which} has the type “{other}”, which does not exist"),
        }
    }
    Ok(Contents { items, enhancements, notes })
}

fn enhancement(op: accounts::Op) -> anyhow::Result<()> {
    call(AnyOp::Accounts(op)).map(drop)
}

fn plugin(args: &[String], usage: &str) -> anyhow::Result<Option<(Source, String)>> {
    let args = Arguments::read(args, &["theme"], &["help"])?;
    let [path] = args.words.as_slice() else {
        println!("Usage: {usage} FILE_OR_FOLDER [--theme=jupiter]");
        if args.flag("help") {
            return Ok(None);
        }
        bail!("name one plugin");
    };
    Ok(Some((Source::open(path)?, args.get("theme").unwrap_or("jupiter").to_owned())))
}

pub fn install(args: &[String]) -> anyhow::Result<()> {
    let Some((source, theme)) = plugin(args, "install_plugin")? else { return Ok(()) };
    let Contents { items, enhancements, mut notes } = contents(&source)?;
    let count = items.len();
    changed(Op::Install { theme: theme.clone(), items })?;
    for Enhancement { name, id } in enhancements {
        // Another version of the plugin can have another id for the same name.
        let new = accounts::Op::AddEnhancement { name: name.clone(), id: id.clone() };
        if enhancement(new).is_err()
            && let Err(e) = enhancement(accounts::Op::ChangeEnhancement { name: name.clone(), id })
        {
            notes.push(format!("the account enhancement “{name}” was not registered: {e:#}"));
        }
    }
    notes.iter().for_each(|n| println!("warn: {n}"));
    println!("Registered {count} groups and links for the theme {theme}. The plugin's own files are not copied.");
    Ok(())
}

pub fn uninstall(args: &[String]) -> anyhow::Result<()> {
    let Some((source, theme)) = plugin(args, "uninstall_plugin")? else { return Ok(()) };
    let (mut groups, mut links) = (vec![], vec![]);
    let all = contents(&source)?;
    for item in all.items {
        match item {
            Item::Group(g) => groups.push(g.id),
            Item::Link(l) => links.push(l.id),
        }
    }
    changed(Op::Uninstall { theme, groups, links })?;
    for Enhancement { name, .. } in all.enhancements {
        // An administrator may have removed it before.
        if let Err(e) = enhancement(accounts::Op::RemoveEnhancement { name: name.clone() }) {
            println!("warn: the account enhancement “{name}” was not removed: {e:#}");
        }
    }
    println!("Removed the plugin from the menu. Its own files are still there.");
    Ok(())
}

fn stem(path: &str) -> anyhow::Result<String> {
    let name = Path::new(path).file_name().and_then(|n| n.to_str()).unwrap_or_default();
    Ok(name.strip_suffix(".conf").unwrap_or(name).to_owned())
        .and_then(|n: String| if n.is_empty() { bail!("“{path}” does not name a file") } else { Ok(n) })
}

pub fn register(args: &[String]) -> anyhow::Result<()> {
    let [path] = args else { bail!("Usage: register_appconfig FILE") };
    let text = fs::read_to_string(path).with_context(|| format!("“{path}” cannot be read"))?;
    let file = stem(path)?;
    changed(Op::Register { file: file.clone(), text })?;
    println!("{file} registered");
    Ok(())
}

fn applications() -> anyhow::Result<Vec<Application>> {
    match op(Op::Applications)? {
        Reply::Applications(all) => Ok(all),
        _ => bail!("the panel sent an unexpected answer"),
    }
}

/// Documented: by the file or by the name.
pub fn unregister(args: &[String]) -> anyhow::Result<()> {
    let [which] = args else { bail!("Usage: unregister_appconfig FILE_OR_NAME") };
    let all = applications()?;
    let file = stem(which)?;
    let found = all.iter().find(|a| a.name == *which).or_else(|| all.iter().find(|a| a.file == file));
    let name = found.map_or_else(|| which.clone(), |a| a.name.clone());
    changed(Op::Unregister { name: name.clone() })?;
    println!("{name} unregistered");
    Ok(())
}

pub fn is_registered(args: &[String]) -> anyhow::Result<()> {
    let [service, name] = args else { bail!("Usage: is_registered_with_appconfig SERVICE NAME") };
    let found = applications()?.iter().any(|a| a.name == *name && a.services.contains(service));
    println!("{}", found as u8);
    Ok(())
}

/// In the form of the documented example.
pub fn show() -> anyhow::Result<()> {
    let all = applications()?;
    println!("---");
    for service in ["cpanel", "webmail", "whostmgr"] {
        let own: Vec<_> = all.iter().filter(|a| a.services.iter().any(|s| s == service)).collect();
        println!("{service}:{}", if own.is_empty() { " []" } else { "" });
        for a in own {
            println!("  -");
            let mut row = panelkeel_admin::plugins::settings(a);
            row["url"] = if a.urls.len() == 1 { a.urls[0].as_str().into() } else { a.urls.clone().into() };
            for (key, value) in row.as_object().into_iter().flatten() {
                match value {
                    Value::Array(list) => {
                        println!("    {key}:");
                        list.iter().for_each(|v| println!("      - {}", plain(v)));
                    }
                    other => println!("    {key}: {}", plain(other)),
                }
            }
        }
    }
    Ok(())
}

/// Quotes only what YAML would read as something else.
fn plain(value: &Value) -> String {
    let text = value.as_str().unwrap_or_default();
    let simple = !text.is_empty()
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-$".contains(&b))
        && !text.starts_with(['-', '.'])
        && text.parse::<f64>().is_err()
        && !["true", "false", "null", "yes", "no", "on", "off"].contains(&text.to_ascii_lowercase().as_str());
    if simple { text.into() } else { value.to_string() }
}
