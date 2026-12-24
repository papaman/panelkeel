//! The applications that plugins register: one file for each, in a documented
//! folder and form. The files are the record, because installers write them too.

use crate::{Failure, FakeSystem, internal, reject, system};
use panelkeel_proto::plugins::Application;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const FOLDER: &str = "/var/cpanel/apps";
const MOST: usize = 500;
const LONGEST: usize = 64 * 1024;
pub(super) const SERVICES: [&str; 3] = ["cpanel", "whostmgr", "webmail"];

pub(super) fn is_name(text: &str) -> bool {
    (1..=100).contains(&text.len())
        && !text.starts_with(['.', '-'])
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Path parts that name one file, without a way up.
pub(super) fn is_path(text: &str) -> bool {
    text.len() <= 1000
        && text.split('/').all(|p| !p.is_empty() && !p.starts_with('.') && !p.contains(char::is_control))
        && !text.contains(['\\', '%', '?', '#'])
}

pub(super) fn is_target(text: &str) -> bool {
    (1..=50).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn list(text: &str) -> Vec<String> {
    text.split([',', '|']).map(str::trim).filter(|t| !t.is_empty()).map(Into::into).collect()
}

/// Also says which settings have no effect.
pub(super) fn read(file: &str, text: &str) -> Result<(Application, Vec<String>), String> {
    let mut app = Application { name: file.into(), file: file.into(), ..Default::default() };
    let mut notes = vec![];
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=').map(|(k, v)| (k.trim(), v.trim())) else {
            return Err(format!("Line {} is not of the form key=value.", n + 1));
        };
        if value.contains(char::is_control) || value.len() > 1000 {
            return Err(format!("The value in line {} is not valid.", n + 1));
        }
        let some = Some(value.to_owned()).filter(|v| !v.is_empty());
        match key {
            "name" => app.name = value.into(),
            "service" => app.services = list(value),
            "user" => app.user = some,
            "phpConfig" => app.php_config = some,
            // One documented example has this name.
            "phpHandler" => app.php_config = app.php_config.or(some),
            "acls" => app.acls = list(value),
            "features" => app.features = list(value),
            "entryurl" => app.entry_url = some.map(|v| v.trim_start_matches('/').into()),
            "displayname" => app.display_name = some,
            "icon" => app.icon = some,
            "target" => app.target = some,
            "searchtext" => app.search_text = some,
            _ if key.strip_prefix("url").is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())) => {
                app.urls.extend(some);
            }
            _ => notes.push(format!("“{}” has no effect", key.escape_debug())),
        }
    }
    check(&app)?;
    let serves = |s: &str| app.services.iter().any(|a| a == s);
    if serves("webmail") {
        notes.push("“webmail” has no effect, because there is no webmail yet".into());
    }
    if serves("whostmgr") && app.entry_url.is_none() {
        notes.push("there is no “entryurl”, so the menu will not show it".into());
    }
    Ok((app, notes))
}

fn check(app: &Application) -> Result<(), String> {
    let bad = |what: &str| Err(format!("The setting “{what}” is missing or not valid."));
    if !is_name(&app.name) {
        return bad("name");
    }
    if app.services.is_empty() || !app.services.iter().all(|s| SERVICES.contains(&s.as_str())) {
        return bad("service");
    }
    // Documented: with a slash in front. Without one it could never match.
    let sound = |url: &str| url.strip_prefix('/').is_some_and(|u| is_path(u.strip_suffix('/').unwrap_or(u)));
    if app.urls.is_empty() || !app.urls.iter().all(|u| sound(u)) {
        return bad("url");
    }
    let server = app.services.iter().any(|s| s == "whostmgr");
    let accounts = app.services.iter().any(|s| s != "whostmgr");
    let names = |all: &[String]| !all.is_empty() && all.iter().all(|a| is_name(a));
    if server && !names(&app.acls) {
        return bad("acls");
    }
    if accounts && !names(&app.features) {
        return bad("features");
    }
    if accounts && app.user.as_deref() == Some("root") {
        return Err("An application for customers cannot run as root.".into());
    }
    if app.user.as_ref().is_some_and(|u| u != "$authuser" && !is_name(u)) {
        return bad("user");
    }
    if app.php_config.as_ref().is_some_and(|p| !is_path(p)) {
        return bad("phpConfig");
    }
    if app.entry_url.as_ref().is_some_and(|u| !is_path(u.split('?').next().unwrap_or(u))) {
        return bad("entryurl");
    }
    if app.icon.as_ref().is_some_and(|i| !is_name(i)) {
        return bad("icon");
    }
    if app.target.as_ref().is_some_and(|t| !is_target(t)) {
        return bad("target");
    }
    Ok(())
}

/// The registered files, each by its name without `.conf`.
pub trait System {
    fn applications(&self) -> Vec<(String, String)>;
    fn write_application(&mut self, file: &str, text: &str) -> io::Result<()>;
    fn remove_application(&mut self, file: &str) -> io::Result<()>;
}

impl System for system::Linux {
    /// A file that others than root could change does not count.
    fn applications(&self) -> Vec<(String, String)> {
        let mut found = vec![];
        let Ok(files) = fs::read_dir(FOLDER) else { return found };
        for file in files.flatten().take(MOST) {
            let path = file.path();
            let Some(stem) = path.file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(".conf")) else {
                continue;
            };
            let text = panelkeel_runner::trusted(&path).and_then(|p| {
                if fs::metadata(&p)?.len() > LONGEST as u64 {
                    return Err(io::ErrorKind::FileTooLarge.into());
                }
                fs::read_to_string(p)
            });
            match text {
                Ok(text) => found.push((stem.to_owned(), text)),
                Err(why) => ignored(stem, &why.to_string()),
            }
        }
        found
    }

    fn write_application(&mut self, file: &str, text: &str) -> io::Result<()> {
        fs::create_dir_all(FOLDER)?;
        let folder = panelkeel_runner::trusted(Path::new(FOLDER))?;
        let new = folder.join(format!(".{file}.new"));
        let _ = fs::remove_file(&new);
        // The mode is documented.
        let mut to = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
        to.write_all(text.as_bytes())?;
        to.sync_all()?;
        fs::rename(new, folder.join(format!("{file}.conf")))
    }

    fn remove_application(&mut self, file: &str) -> io::Result<()> {
        fs::remove_file(panelkeel_runner::trusted(Path::new(FOLDER))?.join(format!("{file}.conf")))
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    files: BTreeMap<String, String>,
}

impl System for FakeSystem {
    fn applications(&self) -> Vec<(String, String)> {
        self.plugins.files.clone().into_iter().collect()
    }
    fn write_application(&mut self, file: &str, text: &str) -> io::Result<()> {
        self.plugins.files.insert(file.into(), text.into());
        Ok(())
    }
    fn remove_application(&mut self, file: &str) -> io::Result<()> {
        self.plugins.files.remove(file).map(|_| ()).ok_or_else(|| io::ErrorKind::NotFound.into())
    }
}

fn ignored(file: &str, why: &str) {
    panelkeel_log::warn!("the application in {FOLDER}/{file}.conf does not count: {why}");
}

/// A file with a mistake does not count.
pub(super) fn all(system: &impl System) -> Vec<Application> {
    let mut apps = vec![];
    for (file, text) in system.applications() {
        match read(&file, &text) {
            Ok((app, _)) => apps.push(app),
            Err(why) => ignored(&file, &why),
        }
    }
    apps.sort_by(|a, b| a.name.cmp(&b.name));
    apps
}

pub(super) fn register(system: &mut impl System, file: &str, text: &str) -> Result<Vec<String>, Failure> {
    if !is_name(file) {
        return reject("The name of the file is not valid.");
    }
    if text.len() > LONGEST {
        return reject("The file is too long.");
    }
    let (app, notes) = read(file, text).map_err(Failure::Rejected)?;
    let there = all(system);
    if let Some(other) = there.iter().find(|a| a.name == app.name && a.file != file) {
        return reject(format!("{}.conf has registered the name “{}” already.", other.file, app.name));
    }
    if there.len() >= MOST {
        return reject("There are too many applications on this server.");
    }
    system.write_application(file, text).map_err(internal("register the application"))?;
    Ok(notes)
}

pub(super) fn unregister(system: &mut impl System, name: &str) -> Result<(), Failure> {
    let Some(app) = all(system).into_iter().find(|a| a.name == name) else {
        return reject(format!("There is no application with the name “{}”.", name.escape_debug()));
    };
    system.remove_application(&app.file).map_err(internal("unregister the application"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_read_as_documented() {
        let text = "# A comment\nservice=whostmgr | cpanel\nurl = /cgi/shop/\nurl2=/cgi/other.cgi\nuser=$authuser\nacls=all, list-accts\n\
                    features=any\nphpHandler=shop\nentryurl=/cgi/shop/index.cgi\nupgradecall=/x\ntarget=_self\n";
        let (app, notes) = read("shop", text).unwrap();
        assert_eq!((app.name.as_str(), app.services.as_slice()), ("shop", &["whostmgr".into(), "cpanel".into()][..]));
        assert_eq!(app.urls, ["/cgi/shop/", "/cgi/other.cgi"]);
        assert_eq!(app.acls, ["all", "list-accts"]);
        assert_eq!(app.entry_url.as_deref(), Some("cgi/shop/index.cgi"));
        assert_eq!(app.php_config.as_deref(), Some("shop"));
        assert_eq!(notes, ["“upgradecall” has no effect"]);
    }

    #[test]
    fn mistakes_are_refused() {
        for text in [
            "url=/x",
            "service=other\nurl=/x\nacls=any",
            "service=whostmgr\nurl=/x",
            "service=whostmgr\nurl=x\nacls=any",
            "service=whostmgr\nurl=/../etc\nacls=any",
            "service=whostmgr\nurl=/a/%2e%2e/b\nacls=any",
            "service=cpanel\nurl=/3rdparty/x\nfeatures=any\nuser=root",
            "service=cpanel\nurl=/3rdparty/x\nfeatures=any\nuser=a b",
            "service=whostmgr\nurl=/x\nacls=any\nentryurl=javascript:alert(1)/../x",
            "service=whostmgr\nurl=/x\nacls=any\nicon=../x.png",
            "service=whostmgr\nurl=/x\nacls=any\nphpConfig=../../etc",
            "service=whostmgr\nurl=/x\nacls=any\nnonsense",
        ] {
            assert!(read("x", text).is_err(), "{text}");
        }
    }
}
