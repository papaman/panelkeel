//! Makes the file of a new plugin, for `install_plugin` here or on another server.

use super::{call, unexpected};
use crate::{Ctx, Handled, Stop, data};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use panelkeel_proto::plugins::{Item, Op, Reply};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;

const MOST_ITEMS: usize = 50;
const LONGEST_ICON: usize = 64 * 1024;
/// Documented for the pictures of plugins.
const ICON_SIDE: u32 = 48;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Group {
    id: String,
    name: String,
    order: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Link {
    id: String,
    name: String,
    group: String,
    order: i64,
    uri: String,
    /// Whether packages can switch it off.
    listed: bool,
    /// In base64.
    icon: String,
}

fn list<T: serde::de::DeserializeOwned>(c: &Ctx, name: &str) -> Result<Vec<T>, Stop> {
    let Some(text) = c.params.text(name) else { return Ok(vec![]) };
    serde_json::from_str(text).map_err(|e| format!("“{name}” is not a list as expected: {e}.").into())
}

fn is_name(text: &str) -> bool {
    let good = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_';
    (1..=50).contains(&text.len()) && text.bytes().all(good) && text.as_bytes()[0].is_ascii_alphanumeric()
}

fn is_id(text: &str) -> bool {
    (1..=100).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The end of the file's name.
fn kind(icon: &[u8]) -> Option<&'static str> {
    if icon.starts_with(b"\x89PNG\r\n\x1a\n") {
        let side = |at: usize| icon.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
        return (side(16) == Some(ICON_SIDE) && side(20) == Some(ICON_SIDE)).then_some("png");
    }
    let text = std::str::from_utf8(icon).ok()?.trim_start_matches('\u{feff}').trim_start();
    ((text.starts_with("<svg") || text.starts_with("<?xml")) && text.contains("<svg")).then_some("svg")
}

fn check(what: &str, id: &str, name: &str, order: i64) -> Result<(), Stop> {
    if !is_id(id) {
        return Err(format!("The ID of each {what} needs 1 to 100 letters, digits, “-” or “_”.").into());
    }
    if name.trim().is_empty() || name.len() > 100 || name.contains(char::is_control) {
        return Err(format!("The {what} “{id}” needs a name of at most 100 characters.").into());
    }
    if !(1..=99).contains(&order) {
        return Err(format!("The order of “{id}” must be from 1 to 99.").into());
    }
    Ok(())
}

pub(super) fn make(c: &Ctx) -> Handled {
    // First, because it checks who asks.
    let Reply::Items(there) = call(c, Op::Items)? else { return Err(unexpected()) };
    let name = c.params.required("name")?;
    if !is_name(name) {
        return Err("The name of a plugin needs 1 to 50 small letters, digits, “-” or “_”.".into());
    }
    let (groups, links): (Vec<Group>, Vec<Link>) = (list(c, "groups")?, list(c, "links")?);
    if links.is_empty() || links.len() + groups.len() > MOST_ITEMS {
        return Err(format!("A plugin needs at least one link, and at most {MOST_ITEMS} items.").into());
    }
    let mut ids = BTreeSet::new();
    let (mut rows, mut files) = (vec![], vec![]);
    for g in &groups {
        check("group", &g.id, &g.name, g.order)?;
        ids.insert(("group", g.id.clone()));
        rows.push(json!({ "type": "group", "id": g.id, "name": g.name, "order": g.order }));
    }
    for l in &links {
        check("link", &l.id, &l.name, l.order)?;
        ids.insert(("link", l.id.clone()));
        if !is_id(&l.group) {
            return Err(format!("The link “{}” needs a group.", l.id).into());
        }
        if l.uri.is_empty() || l.uri.len() > 1000 || !l.uri.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(format!("The link “{}” needs an address without spaces.", l.id).into());
        }
        let icon = STANDARD.decode(&l.icon).unwrap_or_default();
        let Some(end) = kind(&icon).filter(|_| icon.len() <= LONGEST_ICON) else {
            let id = &l.id;
            return Err(
                format!("The picture of “{id}” must be an SVG or a PNG of 48 × 48 pixels, up to 64 KiB.").into()
            );
        };
        let file = format!("{}.{end}", l.id);
        rows.push(json!({
            "type": "link", "id": l.id, "name": l.name, "group_id": l.group, "order": l.order, "uri": l.uri,
            "icon": file, "feature": l.id, "featuremanager": l.listed,
        }));
        files.push((file, icon));
    }
    if ids.len() != rows.len() {
        return Err("Two items have the same ID.".into());
    }
    let found: Vec<&str> = there
        .iter()
        .map(|i| match &i.item {
            Item::Group(g) => ("group", g.id.clone()),
            Item::Link(l) => ("link", l.id.clone()),
        })
        .filter_map(|id| ids.get(&id).map(|(_, id)| id.as_str()))
        .collect();
    let list = serde_json::to_vec_pretty(&Value::Array(rows)).map_err(|e| e.to_string())?;
    files.insert(0, ("install.json".into(), list));
    let content = pack(name, &files).map_err(|e| format!("The file could not be made: {e}."))?;
    data(json!({
        "file": format!("{name}.tar.gz"),
        "content": STANDARD.encode(content),
        // Installing the file here replaces these.
        "replaces": found,
    }))
}

fn pack(folder: &str, files: &[(String, Vec<u8>)]) -> std::io::Result<Vec<u8>> {
    let zipped = flate2::write::GzEncoder::new(vec![], flate2::Compression::default());
    let mut archive = tar::Builder::new(zipped);
    for (name, content) in files {
        let mut header = tar::Header::new_ustar();
        header.set_size(content.len() as u64);
        header.set_mode(0o644);
        archive.append_data(&mut header, format!("{folder}/{name}"), content.as_slice())?;
    }
    archive.into_inner()?.finish()
}
