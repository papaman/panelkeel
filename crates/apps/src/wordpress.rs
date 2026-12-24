//! WordPress sites. Files are handled here, everything that needs WordPress
//! itself in `wordpress.php`.

use crate::users;
use crate::work::{Done, Out, say};
use panelkeel_proto::apps::{Database, Details, Extension, Found, Job};
use serde_json::{Value, json};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// The documented service that WordPress itself asks for updates.
const VERSIONS: &str = "https://api.wordpress.org/core/version-check/1.7/";
const DOWNLOADS: &str = "https://downloads.wordpress.org/";
/// May be in a website's folder before anything is installed.
const ALLOWED: &[&str] = &[".well-known", "cgi-bin"];
/// What a WordPress release has in its folder, and what an installation adds.
const FOLDERS: &[&str] = &["wp-admin", "wp-includes", "wp-content"];
const CODE: &[&str] = &[
    "index.php",
    "license.txt",
    "readme.html",
    "wp-activate.php",
    "wp-blog-header.php",
    "wp-comments-post.php",
    "wp-config-sample.php",
    "wp-config.php",
    "wp-cron.php",
    "wp-links-opml.php",
    "wp-load.php",
    "wp-login.php",
    "wp-mail.php",
    "wp-settings.php",
    "wp-signup.php",
    "wp-trackback.php",
    "xmlrpc.php",
];
/// Caches would mix the copy with the original.
const NOT_COPIED: &[&str] = &["wp-content/cache", "wp-content/object-cache.php", "wp-content/advanced-cache.php"];
const RESULT: u64 = 4 << 20;

pub fn run(out: &Out, job: Job) -> Done<Found> {
    match job {
        Job::FindSites { folders } => Ok(Found::Sites(find(&folders))),
        Job::InstallSite { php, path, address, title, user, password, email, language, database } => {
            let path = Path::new(&path);
            let new = !path.exists();
            fs::create_dir_all(path).map_err(say("make the folder"))?;
            check_empty(path)?;
            let mut added = Vec::new();
            let result = download(out, path, &mut added).and_then(|()| {
                out.step("Installing WordPress");
                let values = json!({
                    "address": address, "title": title, "user": user, "password": password, "email": email,
                    "language": language, "database": database,
                });
                ask(out, &php, path, "install", values)
            });
            match result {
                Ok(v) => Ok(Found::Version(text(&v["version"]))),
                Err(e) => {
                    added.extend(["wp-config.php", ".htaccess"].map(|n| path.join(n)));
                    clear(path, &added, new);
                    Err(e)
                }
            }
        }
        Job::InspectSite { php, path } => {
            let v = ask(out, &php, Path::new(&path), "inspect", json!({}))?;
            Ok(Found::Details(details(v)?))
        }
        Job::UpdateSite { php, path, what } => {
            let path = Path::new(&path);
            let mut problems = Vec::new();
            for (wanted, action, name) in [
                (what.core, "update-core", "WordPress"),
                (what.plugins, "update-plugins", "the plugins"),
                (what.themes, "update-themes", "the themes"),
            ] {
                if wanted {
                    out.step(&format!("Updating {name}"));
                    if let Err(e) = ask(out, &php, path, action, json!({})) {
                        problems.push(e);
                    }
                }
            }
            // The new code changes its tables, so it needs a new process.
            if what.core {
                ask(out, &php, path, "update-tables", json!({}))?;
            }
            if problems.is_empty() {
                Ok(Found::Version(version(path).unwrap_or_default()))
            } else {
                Err(problems.join(" "))
            }
        }
        Job::SignIn { php, path, user, file } => {
            let v = ask(out, &php, Path::new(&path), "sign-in", json!({ "user": user, "file": file }))?;
            Ok(Found::SignIn { address: text(&v["address"]) })
        }
        Job::RemoveSignIn { file } => {
            // Used, if it is gone.
            let _ = fs::remove_file(file);
            Ok(Found::Nothing)
        }
        Job::CopySite { php, from, to, address, database, skip } => {
            copy(out, &php, Path::new(&from), Path::new(&to), &address, &database, &skip)
        }
        Job::RemoveSite { path } => remove(Path::new(&path)).map(|()| Found::Nothing),
        _ => Err("This is not a job for WordPress.".into()),
    }
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_default().into()
}

/// Runs `wordpress.php`. Values travel on its input, because arguments can be seen by all.
fn ask(out: &Out, php: &str, path: &Path, action: &str, values: Value) -> Done<Value> {
    // Plugins print what they want, so the answer is found by a word that they do not know.
    let mark = random().map_err(say("read random numbers"))?;
    let mut child = out
        .command(php)
        .args(["-d", "display_errors=stderr", "-d", "memory_limit=512M", "-d", "opcache.enable_cli=0"])
        .arg(users::files().join("wordpress.php"))
        .current_dir(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(say("start PHP"))?;
    if let Some(mut input) = child.stdin.take() {
        let question = json!({ "action": action, "path": path, "mark": mark, "values": values });
        let _ = input.write_all(question.to_string().as_bytes());
    }
    let mut answer = Vec::new();
    if let Some(mut output) = child.stdout.take() {
        let _ = output.by_ref().take(RESULT).read_to_end(&mut answer);
        let _ = io::copy(&mut output, &mut io::sink());
    }
    child.wait().map_err(say("wait for PHP"))?;
    let answer = String::from_utf8_lossy(&answer);
    let stopped = "PHP stopped before it had finished. The site's own files may have a mistake.";
    let (_, line) = answer.rsplit_once(&mark).ok_or(stopped)?;
    let v: Value = serde_json::from_str(line.lines().next().unwrap_or_default()).map_err(|_| stopped)?;
    match v["error"].as_str() {
        Some(e) => Err(e.into()),
        None => Ok(v),
    }
}

fn random() -> io::Result<String> {
    let mut bytes = [0; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn check_empty(path: &Path) -> Done {
    let other = fs::read_dir(path)
        .map_err(say("read the folder"))?
        .flatten()
        .any(|e| !ALLOWED.iter().any(|a| e.file_name() == *a));
    if other { Err("The folder has files already. Choose an empty or a new folder.".into()) } else { Ok(()) }
}

/// Undoes what a failed job has added.
fn clear(path: &Path, added: &[PathBuf], new: bool) {
    for p in added {
        let _ = fs::remove_dir_all(p).or_else(|_| fs::remove_file(p));
    }
    if new {
        // Fails if there is something else inside.
        let _ = fs::remove_dir(path);
    }
}

fn download(out: &Out, path: &Path, added: &mut Vec<PathBuf>) -> Done {
    out.step("Downloading WordPress");
    let work = out.home.join(format!(".panelkeel/download-{}", std::process::id()));
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&work).map_err(say("make a folder"))?;
    let result = fetch(out, &work).and_then(|()| {
        let from = work.join("wordpress");
        for entry in fs::read_dir(&from).map_err(say("read the download"))?.flatten() {
            let to = path.join(entry.file_name());
            fs::rename(entry.path(), &to).map_err(say("move the files"))?;
            added.push(to);
        }
        Ok(())
    });
    let _ = fs::remove_dir_all(&work);
    result
}

fn fetch(out: &Out, work: &Path) -> Done {
    let ours = std::env::var("PANELKEEL_WORDPRESS_VERSIONS").ok();
    let curl = |address: &str, file: &Path| {
        let mut c = out.command("/usr/bin/curl");
        c.args(["--fail", "--silent", "--show-error", "--location", "--max-time", "300"]);
        if ours.is_none() {
            c.args(["--proto", "=https"]);
        }
        c.arg("--output").arg(file).arg("--").arg(address);
        out.run(&mut c, "WordPress could not be downloaded from wordpress.org. The log says why.")
    };
    let list = work.join("versions.json");
    curl(ours.as_deref().unwrap_or(VERSIONS), &list)?;
    let strange = "wordpress.org gave an answer that is not understood.";
    let v: Value = serde_json::from_slice(&fs::read(&list).map_err(say("read the versions"))?).map_err(|_| strange)?;
    let address = v["offers"][0]["download"].as_str().and_then(|a| a.strip_suffix(".zip")).ok_or(strange)?;
    if ours.is_none() && !address.starts_with(DOWNLOADS) {
        return Err(strange.into());
    }
    let address = format!("{address}.tar.gz");
    let (archive, sum) = (work.join("wordpress.tar.gz"), work.join("wordpress.sha1"));
    curl(&address, &archive)?;
    curl(&format!("{address}.sha1"), &sum)?;
    let wanted = fs::read_to_string(&sum).map_err(say("read the checksum"))?;
    let got = out
        .command("/usr/bin/sha1sum")
        .arg(&archive)
        .stdout(Stdio::piped())
        .output()
        .map_err(say("check the download"))?;
    let got = String::from_utf8_lossy(&got.stdout);
    let first = |t: &str| t.split_whitespace().next().unwrap_or_default().to_owned();
    if first(&wanted).len() != 40 || first(&wanted) != first(&got) {
        return Err("The download does not have the checksum that wordpress.org publishes, so it was not used.".into());
    }
    out.run(
        out.command("/usr/bin/tar")
            .args(["-xzf"])
            .arg(&archive)
            .args(["--no-same-owner", "-C"])
            .arg(work)
            .arg("wordpress"),
        "The download could not be unpacked. The log says why.",
    )
}

/// The version in the files. Read without running them.
fn version(path: &Path) -> Option<String> {
    let mut text = String::new();
    fs::File::open(path.join("wp-includes/version.php")).ok()?.take(64 << 10).read_to_string(&mut text).ok()?;
    let line = text.lines().find_map(|l| l.trim().strip_prefix("$wp_version"))?;
    let found = line.split(['\'', '"']).nth(1)?;
    (found.len() < 40).then(|| found.into())
}

/// In the folders and directly below them.
fn find(folders: &[String]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for folder in folders.iter().map(Path::new) {
        let below = fs::read_dir(folder).into_iter().flatten().flatten();
        let below = below.filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path());
        for path in std::iter::once(folder.to_owned()).chain(below) {
            if let (true, Some(version), Some(p)) =
                (path.join("wp-config.php").is_file(), version(&path), path.to_str())
            {
                found.push((p.into(), version));
            }
        }
    }
    found
}

fn details(v: Value) -> Done<Details> {
    let mut d: Details = serde_json::from_value(v).map_err(|_| "The site gave an answer that is not understood.")?;
    // The customer's code wrote this, so it may be far too much.
    let short = |t: &mut String| *t = t.chars().take(300).collect();
    [&mut d.title, &mut d.address, &mut d.version].into_iter().for_each(short);
    d.administrators.truncate(200);
    d.administrators.iter_mut().for_each(short);
    for list in [&mut d.plugins, &mut d.themes] {
        list.truncate(500);
        for Extension { name, version, update, .. } in list {
            [name, version].into_iter().chain(update).for_each(short);
        }
    }
    Ok(d)
}

fn copy(
    out: &Out,
    php: &str,
    from: &Path,
    to: &Path,
    address: &str,
    database: &Database,
    skip: &[String],
) -> Done<Found> {
    if !from.join("wp-config.php").is_file() {
        return Err("The site has no wp-config.php in its folder, so it cannot be copied.".into());
    }
    let new = !to.exists();
    fs::create_dir_all(to).map_err(say("make the folder"))?;
    check_empty(to)?;
    let mut added = Vec::new();
    let mut work = || {
        out.step("Copying the files");
        let mut skipped: Vec<PathBuf> = skip.iter().map(Into::into).collect();
        skipped.extend(NOT_COPIED.iter().map(|n| from.join(n)));
        skipped.extend(ALLOWED.iter().map(|n| from.join(n)));
        skipped.push(to.into());
        for entry in fs::read_dir(from).map_err(say("read the folder"))?.flatten() {
            let target = to.join(entry.file_name());
            // A sign-in address of the original must not become one of the copy.
            let sign_in = entry.file_name().to_string_lossy().starts_with("panelkeel-sign-in-");
            if sign_in || skipped.contains(&entry.path()) {
                continue;
            }
            added.push(target.clone());
            copy_tree(&entry.path(), &target, &skipped).map_err(say("copy the files"))?;
        }
        out.step("Copying the database");
        let values = json!({ "to": to, "address": address, "database": database });
        ask(out, php, from, "copy", values)?;
        // Proof that the copy does not use the database of the original, before it is started.
        let used = ask(out, php, to, "database", json!({}))?;
        if used["name"].as_str() != Some(&database.name) {
            return Err("The copy still uses the database of the original, so it was removed.".into());
        }
        out.step("Finishing the copy");
        ask(out, php, to, "finish-copy", json!({}))
    };
    match work() {
        Ok(_) => Ok(Found::Version(version(to).unwrap_or_default())),
        Err(e) => {
            clear(to, &added, new);
            Err(e)
        }
    }
}

fn copy_tree(from: &Path, to: &Path, skipped: &[PathBuf]) -> io::Result<()> {
    if skipped.iter().any(|s| s == from) {
        return Ok(());
    }
    let kind = fs::symlink_metadata(from)?;
    if kind.is_symlink() {
        std::os::unix::fs::symlink(fs::read_link(from)?, to)
    } else if kind.is_dir() {
        fs::create_dir(to)?;
        for entry in fs::read_dir(from)? {
            let entry = entry?;
            copy_tree(&entry.path(), &to.join(entry.file_name()), skipped)?;
        }
        fs::set_permissions(to, kind.permissions())
    } else if kind.is_file() {
        // The configuration of the original must not be readable for a moment by others.
        let mut target = fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(to)?;
        io::copy(&mut fs::File::open(from)?, &mut target)?;
        target.set_permissions(kind.permissions())
    } else {
        // Sockets and pipes belong to running programs.
        Ok(())
    }
}

/// Only what belongs to WordPress. Other files of the customer stay.
fn remove(path: &Path) -> Done {
    if !path.exists() {
        return Ok(());
    }
    let gone = |r: io::Result<()>| match r {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(say("delete all files")(e)),
        _ => Ok(()),
    };
    for name in FOLDERS {
        let p = path.join(name);
        // The customer may have put a link there.
        gone(if p.is_symlink() { fs::remove_file(p) } else { fs::remove_dir_all(p) })?;
    }
    for name in CODE {
        gone(fs::remove_file(path.join(name)))?;
    }
    let rules = path.join(".htaccess");
    if let Ok(text) = fs::read_to_string(&rules)
        && let Some(rest) = without_rules(&text)
    {
        gone(if rest.trim().is_empty() { fs::remove_file(&rules) } else { fs::write(&rules, rest) })?;
    }
    Ok(())
}

/// The file without WordPress' own part. Nothing if it has none.
fn without_rules(text: &str) -> Option<String> {
    let (before, rest) = text.split_once("# BEGIN WordPress")?;
    let (_, after) = rest.split_once("# END WordPress")?;
    Some(format!("{before}{}", after.trim_start_matches('\n')))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_files_of_wordpress_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("keep"), "").unwrap();
        fs::create_dir(p.join("wp-admin")).unwrap();
        std::os::unix::fs::symlink(outside.path(), p.join("wp-content")).unwrap();
        for f in ["wp-config.php", "index.php", "mine.txt", "wp-admin/x"] {
            fs::write(p.join(f), "").unwrap();
        }
        fs::write(p.join(".htaccess"), "Options -Indexes\n# BEGIN WordPress\nx\n# END WordPress\n").unwrap();
        remove(p).unwrap();
        let mut left: Vec<_> = fs::read_dir(p).unwrap().map(|e| e.unwrap().file_name()).collect();
        left.sort();
        assert_eq!(left, [".htaccess", "mine.txt"]);
        assert_eq!(fs::read_to_string(p.join(".htaccess")).unwrap(), "Options -Indexes\n");
        assert!(outside.path().join("keep").exists());
    }

    #[test]
    fn a_copy_leaves_out_other_sites_and_itself() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        fs::create_dir_all(a.join("x/other")).unwrap();
        fs::write(a.join("x/file"), "1").unwrap();
        std::os::unix::fs::symlink("/etc/passwd", a.join("link")).unwrap();
        copy_tree(&a, &b, &[a.join("x/other")]).unwrap();
        assert_eq!(fs::read_to_string(b.join("x/file")).unwrap(), "1");
        assert!(!b.join("x/other").exists());
        assert!(b.join("link").is_symlink());
    }
}
