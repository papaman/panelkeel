//! Web applications: gets their source, finds out what it is, and builds it.

use crate::work::{Done, Out, say};
use crate::{forward, runtimes, users};
use panelkeel_proto::Secret;
use panelkeel_proto::apps::Environment;
use panelkeel_proto::webapps::*;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

fn failure(category: &str, phase: &str, reason: &str, detail: impl Into<String>) -> Box<DeployError> {
    Box::new(DeployError::new(category, phase, reason, detail))
}

/// Of a log, for the last lines.
const TAIL: u64 = 1 << 20;
/// More would not reach the program.
const ENV_FILE: u64 = 512 << 10;

pub fn run(out: &Out, job: Job) -> Done<Found> {
    match job {
        Job::Stage { dir, source, appdir, passphrase } => {
            stage(out, Path::new(&dir), &source, appdir, passphrase.as_ref())
        }
        Job::Detect { dir, appdir } => {
            let root = root(Path::new(&dir), &appdir)?;
            Ok(Found::Detected { detected: detect(&root), look: look(out, &root) })
        }
        Job::Look(all) => Ok(Found::Look(
            all.iter().map(|(dir, appdir)| Some(look(out, &root(Path::new(dir), appdir).ok()?))).collect(),
        )),
        Job::SetEnvironment { dir, appdir, environment } => {
            set_environment(out, &root(Path::new(&dir), &appdir)?, &environment)
        }
        Job::Pull { dir, source, passphrase } => {
            Ok(match pull(out, &Path::new(&dir).join("source"), &source, passphrase.as_ref()) {
                Ok(()) => Found::Set,
                Err((category, message)) => Found::BadSource { category: category.into(), message },
            })
        }
        Job::Build(b) => Ok(match build(out, &b) {
            Ok(()) => Found::Built,
            Err(e) => {
                out.note(&e.detail);
                Found::NotBuilt(e)
            }
        }),
        Job::Remove { dir } => remove(Path::new(&dir)).map(|()| Found::Removed),
        Job::Tail { path, lines } => tail(&out.home.join(path), lines).map(Found::Lines),
        Job::Probe(all) => {
            let one = |(address, socket): &(String, Option<String>)| probe(out, address, socket.as_deref());
            // Together, because each can take as long as its limit.
            Ok(Found::Probes(std::thread::scope(|s| {
                let all: Vec<_> = all.iter().map(|a| s.spawn(move || one(a))).collect();
                all.into_iter().map(|t| t.join().unwrap_or_default()).collect()
            })))
        }
    }
}

/// The folder with the application's `package.json`. Links in it lead only where the customer may go.
fn root(dir: &Path, appdir: &str) -> Done<PathBuf> {
    let root = dir.join("source").join(appdir);
    if root.is_dir() { Ok(root) } else { Err("The application's folder is not in its source.".into()) }
}

fn folder(path: &Path, mode: u32) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(mode).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn clear(path: &Path) -> io::Result<()> {
    let gone = match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(e) => Err(e),
    };
    gone.or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(e) })
}

// ---- the source ----

/// A published name of the reason, and a message.
type Bad = (&'static str, String);

fn stage(out: &Out, dir: &Path, source: &Source, appdir: Option<String>, passphrase: Option<&Secret>) -> Done<Found> {
    // The web server passes through to the files of applications without a program, and may not look around.
    if let Some(all) = dir.parent() {
        folder(all, 0o711).map_err(say("make the folder"))?;
    }
    folder(dir, 0o711).map_err(say("make the folder"))?;
    let new = dir.join("source.new");
    clear(&new).map_err(say("remove an earlier attempt"))?;
    let result = place(out, &new, source, appdir, passphrase);
    let staged = match result {
        Ok((appdir, branch)) => {
            let at = new.join(&appdir);
            let staged = Found::Staged { appdir, branch, detected: detect(&at), look: look(out, &at) };
            let old = dir.join("source");
            clear(&old)
                .and_then(|()| fs::rename(&new, &old))
                .and_then(|()| fs::set_permissions(&old, fs::Permissions::from_mode(0o700)))
                .map_err(say("put the source in its place"))?;
            staged
        }
        Err((category, message)) => Found::BadSource { category: category.into(), message },
    };
    let _ = clear(&new);
    // Gone only if nothing is in it.
    let _ = fs::remove_dir(dir);
    Ok(staged)
}

fn place(
    out: &Out,
    to: &Path,
    source: &Source,
    appdir: Option<String>,
    passphrase: Option<&Secret>,
) -> Result<(String, Option<String>), Bad> {
    let invalid = |m: String| ("source_invalid", m);
    let mut branch = None;
    match source {
        Source::Archive { path } => {
            let archive = out.home.join(path);
            if !archive.is_file() {
                return Err(invalid("The home directory has no such file.".into()));
            }
            fs::create_dir(to).map_err(|e| invalid(say("make the folder")(e)))?;
            let unpacked = if is_zip(&archive) {
                // It leaves out what leads outside.
                out.command("/usr/bin/python3")
                    .args(["-I", "-m", "zipfile", "-e"])
                    .arg(&archive)
                    .arg(to)
                    .current_dir(to)
                    .status()
            } else {
                out.command("/usr/bin/tar")
                    .args(["--no-same-owner", "--no-same-permissions", "-C"])
                    .arg(to)
                    .arg("-xf")
                    .arg(&archive)
                    .status()
            };
            if !unpacked.is_ok_and(|s| s.success()) {
                return Err(invalid("The file is not a ZIP or tar archive that can be unpacked.".into()));
            }
        }
        Source::Git { url, branch: wanted, key } => {
            let mut command = git(out, key.as_deref(), passphrase)?;
            // All commits would only take room. Later ones are fetched on top.
            command.args(["clone", "--quiet", "--depth", "1", "--single-branch"]);
            if let Some(b) = wanted {
                command.args(["--branch", b]);
            }
            command.arg("--").arg(url).arg(to);
            fetch(out, command)?;
            branch = ask(out, to, &["symbolic-ref", "--short", "-q", "HEAD"]);
        }
    }
    let appdir = match appdir {
        Some(a) if to.join(&a).is_dir() => a,
        Some(_) => return Err(invalid("The source has no such folder.".into())),
        None => only_folder(to).unwrap_or_default(),
    };
    Ok((appdir, branch))
}

fn is_zip(path: &Path) -> bool {
    let mut start = [0; 4];
    File::open(path).and_then(|mut f| f.read_exact(&mut start)).is_ok() && &start == b"PK\x03\x04"
}

/// The one folder at the top with a `package.json`, if the top has none: archives of repositories are made like that.
fn only_folder(at: &Path) -> Option<String> {
    if at.join("package.json").is_file() || at.join("index.html").is_file() {
        return None;
    }
    let all = fs::read_dir(at).ok()?.flatten();
    let mut found =
        all.filter(|e| e.path().join("package.json").is_file()).filter_map(|e| e.file_name().into_string().ok());
    let one = found.next()?;
    // The same rules as for a folder that the customer names.
    let good = |b: u8| b.is_ascii_alphanumeric() || b"-_.@+".contains(&b);
    (found.next().is_none() && one.bytes().all(good) && !one.starts_with('-')).then_some(one)
}

/// Asks nobody. A key with a passphrase gets it from a script that only the customer can read,
/// because arguments are visible to every account.
fn git(out: &Out, key: Option<&str>, passphrase: Option<&Secret>) -> Result<Command, Bad> {
    let mut command = out.command("/usr/bin/git");
    command.env("GIT_TERMINAL_PROMPT", "0").env_remove("SSH_ASKPASS");
    let mut ssh = "ssh -o StrictHostKeyChecking=accept-new -o PasswordAuthentication=no \
                   -o KbdInteractiveAuthentication=no"
        .to_owned();
    let mut asks = false;
    if let Some(name) = key {
        let file = out.home.join(".ssh").join(name);
        let text = fs::read_to_string(&file)
            .map_err(|_| ("source_auth_failed", format!("There is no key “{name}” in the folder .ssh.")))?;
        if opens(&file, None).is_err() {
            if !text.contains("BEGIN OPENSSH PRIVATE KEY") {
                return Err((
                    "source_auth_failed",
                    "This key has an old format that cannot be used with its passphrase. Make a new key.".into(),
                ));
            }
            let Some(p) = passphrase else {
                return Err((
                    "source_passphrase_required",
                    "The key has a passphrase. Send it as “sshkeypass” in the body.".into(),
                ));
            };
            let script = askpass(out).map_err(|e| ("source_auth_failed", say("use the passphrase")(e)))?;
            if opens(&file, Some((&script, p))).is_err() {
                return Err(("source_passphrase_required", "The passphrase of the key is wrong.".into()));
            }
            command.env("SSH_ASKPASS", &script).env("SSH_ASKPASS_REQUIRE", "force").env("PANELKEEL_PASSPHRASE", &p.0);
            asks = true;
        }
        // The name has been checked: letters, digits, “.”, “_” and “-”.
        ssh += &format!(" -i \"{}\" -o IdentitiesOnly=yes", file.display());
    }
    if !asks {
        ssh += " -o BatchMode=yes";
    }
    command.env("GIT_SSH_COMMAND", ssh);
    Ok(command)
}

fn askpass(out: &Out) -> io::Result<PathBuf> {
    let dir = out.home.join(".panelkeel");
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
    let path = dir.join("askpass.sh");
    let _ = fs::remove_file(&path);
    let mut file = OpenOptions::new().create_new(true).write(true).mode(0o700).open(&path)?;
    // The passphrase itself is only in the environment of the programs that need it.
    file.write_all(b"#!/bin/sh\nprintf '%s\\n' \"$PANELKEEL_PASSPHRASE\"\n")?;
    Ok(path)
}

/// Whether a private key can be read with this passphrase, or without one.
fn opens(key: &Path, with: Option<(&Path, &Secret)>) -> io::Result<()> {
    let mut c = Command::new("/usr/bin/ssh-keygen");
    c.arg("-y").arg("-f").arg(key).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    match with {
        None => c.args(["-P", ""]),
        Some((script, p)) => {
            c.env("SSH_ASKPASS", script).env("SSH_ASKPASS_REQUIRE", "force").env("PANELKEEL_PASSPHRASE", &p.0)
        }
    };
    if c.status()?.success() { Ok(()) } else { Err(io::ErrorKind::PermissionDenied.into()) }
}

/// Runs a Git command that uses the network, and says why it failed.
fn fetch(out: &Out, mut command: Command) -> Result<(), Bad> {
    let ended = command.stderr(Stdio::piped()).output().map_err(|e| ("source_invalid", say("start Git")(e)))?;
    if ended.status.success() {
        return Ok(());
    }
    let text = String::from_utf8_lossy(&ended.stderr);
    out.note(&text);
    Err(refused(&text))
}

fn refused(text: &str) -> Bad {
    let has = |all: &[&str]| all.iter().any(|t| text.contains(t));
    if has(&["Host key verification failed", "HOST IDENTIFICATION HAS CHANGED"]) {
        (
            "source_host_key_failed",
            "The server of the repository shows another key than the one that is known. Check its key first.".into(),
        )
    } else if has(&["Permission denied", "Too many authentication failures"]) {
        ("source_auth_failed", "The server of the repository did not accept the account's SSH keys.".into())
    } else if has(&[
        "could not read Username",
        "could not read Password",
        "Authentication failed",
        "terminal prompts disabled",
    ]) {
        (
            "source_credentials_required",
            "The repository is private or does not exist. Use its SSH address with a key.".into(),
        )
    } else {
        let last =
            text.lines().rfind(|l| l.starts_with("fatal:") || l.starts_with("ssh:")).unwrap_or("Git gave no reason.");
        let last: String = last.chars().take(300).collect();
        ("source_invalid", format!("Git could not get the repository: {last}"))
    }
}

fn ask(out: &Out, at: &Path, args: &[&str]) -> Option<String> {
    let mut c = out.command("/usr/bin/git");
    // Without the limit, Git would find a repository further up.
    if let Some(above) = at.parent() {
        c.env("GIT_CEILING_DIRECTORIES", above);
    }
    let answer = c.arg("-C").arg(at).args(args).stdout(Stdio::piped()).stderr(Stdio::null()).output().ok()?;
    answer.status.success().then(|| String::from_utf8_lossy(&answer.stdout).trim_end().to_owned())
}

fn pull(out: &Out, at: &Path, source: &Source, passphrase: Option<&Secret>) -> Result<(), Bad> {
    let Source::Git { branch, key, .. } = source else { return Ok(()) };
    let branch = branch.as_deref().unwrap_or("HEAD");
    let mut command = git(out, key.as_deref(), passphrase)?;
    command.arg("-C").arg(at).args(["fetch", "--quiet", "origin", branch]);
    fetch(out, command)?;
    let merged = out.command("/usr/bin/git").arg("-C").arg(at).args(["merge", "--ff-only", "FETCH_HEAD"]).status();
    if merged.is_ok_and(|s| s.success()) {
        return Ok(());
    }
    Err((
        "source_invalid",
        "Git could not update the source, because its files were changed here or the branch was rewritten.".into(),
    ))
}

// ---- what it is ----

fn package(at: &Path) -> Option<Value> {
    let mut text = Vec::new();
    File::open(at.join("package.json")).ok()?.take(1 << 20).read_to_end(&mut text).ok()?;
    serde_json::from_slice(&text).ok()
}

/// Frameworks by a package that they need: name, what they make, the start (a script or a command), the output.
/// The more special ones first, because they bring others.
type Known = (&'static str, &'static str, Category, Option<&'static str>, Option<&'static str>);
const KNOWN: &[Known] = &[
    ("next", "nextjs", Category::Server, None, None),
    ("nuxt", "nuxt", Category::Server, Some("node .output/server/index.mjs"), None),
    ("@remix-run/serve", "remix", Category::Server, None, None),
    ("@react-router/serve", "react-router", Category::Server, None, None),
    ("@sveltejs/adapter-node", "sveltekit", Category::Server, Some("node build"), None),
    ("@sveltejs/adapter-static", "sveltekit", Category::Static, None, Some("build")),
    ("@astrojs/node", "astro", Category::Server, Some("node dist/server/entry.mjs"), None),
    ("astro", "astro", Category::Static, None, Some("dist")),
    ("@nestjs/core", "nestjs", Category::Server, None, None),
    ("gatsby", "gatsby", Category::Static, None, Some("public")),
    ("@docusaurus/core", "docusaurus", Category::Static, None, Some("build")),
    ("@11ty/eleventy", "eleventy", Category::Static, None, Some("_site")),
    ("vuepress", "vuepress", Category::Static, None, Some("docs/.vuepress/dist")),
    ("react-scripts", "create-react-app", Category::Static, None, Some("build")),
    ("@vue/cli-service", "vue-cli", Category::Static, None, Some("dist")),
    ("@angular/core", "angular", Category::Static, None, Some("dist")),
    ("express", "express", Category::Server, None, None),
    ("fastify", "fastify", Category::Server, None, None),
    ("koa", "koa", Category::Server, None, None),
    ("@hapi/hapi", "hapi", Category::Server, None, None),
    ("vite", "vite", Category::Static, None, Some("dist")),
    ("parcel", "parcel", Category::Static, None, Some("dist")),
];

fn manager(at: &Path, package: &Value) -> String {
    let named = package["packageManager"].as_str().and_then(|p| p.split('@').next());
    let files = [("pnpm-lock.yaml", "pnpm"), ("yarn.lock", "yarn"), ("bun.lock", "bun"), ("bun.lockb", "bun")];
    let locked = || files.iter().find(|(f, _)| at.join(f).is_file()).map(|(_, m)| *m);
    named.filter(|m| ["npm", "yarn", "pnpm", "bun"].contains(m)).or_else(locked).unwrap_or("npm").into()
}

pub fn detect(at: &Path) -> Detected {
    let Some(package) = package(at) else {
        // Pages without anything to build.
        let pages = at.join("index.html").is_file();
        return Detected {
            category: if pages { Category::Static } else { Category::Other },
            confidence: if pages { Confidence::Low } else { Confidence::None },
            output_dir: pages.then(|| ".".into()),
            package_manager: "npm".into(),
            ..Detected::default()
        };
    };
    let manager = manager(at, &package);
    let script = |name: &str| package["scripts"][name].is_string().then(|| format!("{manager} run {name}"));
    let needs = |name: &str| ["dependencies", "devDependencies"].iter().any(|k| package[k][name].is_string());
    let known = KNOWN.iter().find(|k| needs(k.0));
    let start = script("start:prod").or_else(|| script("start"));
    let main = || {
        let named = package["main"].as_str().map(str::to_owned);
        let usual = ["server.js", "app.js", "index.js"].map(str::to_owned);
        let plain = |f: &String| f.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-/".contains(&b));
        named.into_iter().chain(usual).filter(plain).find(|f| at.join(f).is_file()).map(|f| format!("node {f}"))
    };
    let range = package["engines"]["node"].as_str().map(|r| r.chars().filter(|c| !c.is_control()).take(200).collect());
    let mut found = Detected {
        build_command: script("build"),
        package_manager: manager.clone(),
        range,
        framework: known.map(|k| k.1.into()),
        ..Detected::default()
    };
    match known {
        Some((_, _, Category::Static, _, output)) => {
            found.category = Category::Static;
            found.confidence = Confidence::High;
            found.output_dir = output.map(|o| angular_output(at, &package).unwrap_or_else(|| o.into()));
        }
        Some((_, _, category, command, _)) => {
            found.category = *category;
            found.startup_command = command.map(str::to_owned).or(start).or_else(main);
            found.confidence = if found.startup_command.is_some() { Confidence::High } else { Confidence::Low };
        }
        None => {
            found.startup_command = start.or_else(main);
            (found.category, found.confidence) = match (&found.startup_command, &found.build_command) {
                (Some(_), _) => (Category::Server, Confidence::Low),
                (None, Some(_)) => (Category::Static, Confidence::Low),
                (None, None) => (Category::Other, Confidence::None),
            };
            found.output_dir = (found.category == Category::Static).then(|| "dist".into());
        }
    }
    found
}

/// Angular puts its output into a folder with the project's name.
fn angular_output(at: &Path, package: &Value) -> Option<String> {
    let text = fs::read(at.join("angular.json")).ok()?;
    let settings: Value = serde_json::from_slice(&text).ok()?;
    let projects = settings["projects"].as_object()?;
    let name = package["name"]
        .as_str()
        .filter(|n| projects.contains_key(*n))
        .or_else(|| projects.keys().next().map(String::as_str))?;
    let options = &projects[name]["architect"]["build"];
    let path = &options["options"]["outputPath"];
    let base = path.as_str().or_else(|| path["base"].as_str()).map_or_else(|| format!("dist/{name}"), str::to_owned);
    let new = options["builder"].as_str().is_some_and(|b| b.ends_with(":application"));
    Some(if new { format!("{base}/browser") } else { base }).filter(|p| !p.contains("..") && !p.starts_with('/'))
}

fn look(out: &Out, at: &Path) -> Look {
    let environment = environment(at).unwrap_or_default();
    let plain = environment.into_iter().map(|(n, v)| (n, v.0)).collect();
    let range = package(at).and_then(|p| Some(p["engines"]["node"].as_str()?.chars().take(200).collect()));
    Look { environment: plain, env_status: env_status(out, at), range }
}

/// The variables of an application, from its own file.
pub fn environment(at: &Path) -> Done<Environment> {
    let path = at.join(".env");
    // Anything else could keep us waiting.
    if !fs::metadata(&path).is_ok_and(|m| m.is_file()) {
        return Ok(Environment::new());
    }
    let mut text = Vec::new();
    File::open(&path).and_then(|f| f.take(ENV_FILE).read_to_end(&mut text)).map_err(say("read the variables"))?;
    variables(&String::from_utf8_lossy(&text)).map_err(|e| format!("The file .env cannot be used. {e}"))
}

/// Whether the repository would publish the file with the variables.
fn env_status(out: &Out, at: &Path) -> EnvStatus {
    if !in_repository(at) {
        return EnvStatus::Ok;
    }
    let git = |args: &[&str]| {
        let mut c = out.command("/usr/bin/git");
        let answer = c.arg("-C").arg(at).args(args).stdout(Stdio::piped()).stderr(Stdio::null()).output().ok()?;
        answer.status.success().then(|| String::from_utf8_lossy(&answer.stdout).trim_end().to_owned())
    };
    if git(&["ls-files", "--error-unmatch", "--", ".env"]).is_some() {
        return EnvStatus::Tracked;
    }
    // Only a rule that is in the repository too, not one that somebody has just for themselves.
    let rule = git(&["check-ignore", "--no-index", "-v", "--", ".env"]);
    let file = rule.as_deref().and_then(|r| r.split(':').next()).filter(|f| f.ends_with(".gitignore"));
    let committed = |f: &str| git(&["ls-files", "--error-unmatch", "--", f]).is_some();
    if file.is_some_and(committed) { EnvStatus::Ok } else { EnvStatus::NotIgnored }
}

/// Looks for `.git` up to the top of the source.
fn in_repository(at: &Path) -> bool {
    let mut here = Some(at);
    while let Some(path) = here {
        if path.join(".git").exists() {
            return true;
        }
        if path.file_name().is_some_and(|n| n == "source" || n == "source.new") {
            return false;
        }
        here = path.parent();
    }
    false
}

fn set_environment(out: &Out, at: &Path, environment: &Environment) -> Done<Found> {
    if !environment.is_empty() {
        let status = env_status(out, at);
        if status != EnvStatus::Ok {
            return Ok(Found::NotEditable(status));
        }
    }
    let path = at.join(".env");
    if environment.is_empty() {
        // One that belongs to the repository stays, without its values.
        if env_status(out, at) == EnvStatus::Tracked {
            fs::write(&path, "").map_err(say("write the variables"))?;
        } else {
            clear(&path).map_err(say("remove the variables"))?;
        }
        return Ok(Found::Set);
    }
    let text: String = environment.iter().map(|(n, v)| format!("{n}={}\n", v.0)).collect();
    let new = at.join(".env.panelkeel");
    let _ = fs::remove_file(&new);
    let mut file =
        OpenOptions::new().create_new(true).write(true).mode(0o600).open(&new).map_err(say("write the variables"))?;
    file.write_all(text.as_bytes()).and_then(|()| fs::rename(&new, &path)).map_err(say("write the variables"))?;
    Ok(Found::Set)
}

// ---- the build ----

/// A command that a customer wrote, for their shell. Not as an argument, which every account can see.
pub fn shell(command: &str) -> Command {
    let mut c = Command::new("/bin/bash");
    c.args(["-c", "c=$PANELKEEL_COMMAND; unset PANELKEEL_COMMAND; eval \"$c\""]).env("PANELKEEL_COMMAND", command);
    c
}

/// Where a program looks for others: first the chosen version of Node.js.
pub fn search_path(tag: &str) -> Done<String> {
    let bin = runtimes::folder(tag).ok_or_else(|| format!("This server has no Node.js {tag}."))?;
    Ok(format!("{}:/usr/local/bin:/usr/bin:/bin", bin.display()))
}

fn build(out: &Out, b: &Build) -> Result<(), Box<DeployError>> {
    let failed = |phase: &str, reason: &str, detail: String| failure("build_failed", phase, reason, detail);
    let dir = Path::new(&b.dir);
    if let Some(source) = &b.pull {
        out.step("Fetching the newest commits");
        pull(out, &dir.join("source"), source, None).map_err(|(c, m)| failure(c, "pull", "nonzero_exit", m))?;
    }
    let at = root(dir, &b.appdir).map_err(|e| failed("source", "missing", e))?;
    let search = search_path(&b.tag).map_err(|e| failed("provision", "toolchain_missing", e))?;
    let prepare = |c: &mut Command| {
        c.current_dir(&at).env("PATH", &search).env("NEXT_TELEMETRY_DISABLED", "1");
        // The version in package.json would be downloaded by a program that this server may not have.
        c.env("COREPACK_ENABLE_STRICT", "0").env("npm_config_manage_package_manager_versions", "false");
    };
    let own = package(&at);
    if let Some(p) = &own {
        let found = manager(&at, p);
        if b.manager_chosen && found != b.manager {
            out.note(&format!("The source asks for {found}, and {} was chosen for this application.", b.manager));
        }
        out.step(&format!("Installing the packages with {}, for Node.js {}", b.manager, b.tag));
        install(out, &at, &b.manager, &search, p, &prepare)?;
    }
    if let Some(command) = &b.command {
        out.step(&format!("Building: {command}"));
        let mut c = shell(command);
        c.stdin(Stdio::null()).stdout(out.sink()).stderr(out.sink());
        prepare(&mut c);
        let environment = environment(&at).map_err(|e| failed("build", "worker_exception", e))?;
        c.envs(environment.iter().chain(&b.environment).map(|(n, v)| (n, &v.0)));
        let status = c.status().map_err(|e| failed("build", "worker_exception", say("start the build")(e)))?;
        if !status.success() {
            return Err(failed("build", reason(status), format!("The build command ended with {}.", ending(status))));
        }
    }
    if let Some(output) = &b.output {
        out.step("Publishing the files");
        publish(out, dir, &at.join(output))?;
    }
    Ok(())
}

fn ending(status: ExitStatus) -> String {
    match (status.code(), status.signal()) {
        (Some(127), _) => "code 127, which means that a program was not found".into(),
        (Some(c), _) => format!("code {c}"),
        (_, Some(9)) => "signal 9, which often means that the account's memory was used up".into(),
        (_, Some(s)) => format!("signal {s}"),
        _ => "an unknown result".into(),
    }
}

fn reason(status: ExitStatus) -> &'static str {
    // A shell reports a signal as 128 and its number.
    match (status.code(), status.signal()) {
        (Some(137), _) | (_, Some(9)) => "oom_suspected",
        (Some(127), _) => "toolchain_missing",
        _ => "nonzero_exit",
    }
}

/// Packages of another computer or version would not fit, so they are always installed anew.
/// The old ones come back if that fails, because the application may still run with them.
fn install(
    out: &Out,
    at: &Path,
    manager: &str,
    search: &str,
    package: &Value,
    prepare: &dyn Fn(&mut Command),
) -> Result<(), Box<DeployError>> {
    let (now, before) = (at.join("node_modules"), at.join(".node_modules.before"));
    let moved = clear(&before).and_then(|()| match fs::rename(&now, &before) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    });
    moved.map_err(|e| failure("build_failed", "build", "worker_exception", say("put the old packages aside")(e)))?;
    let result = install_new(out, at, manager, search, package, prepare);
    if result.is_err() && before.exists() {
        let _ = clear(&now).and_then(|()| fs::rename(&before, &now));
    }
    let _ = clear(&before);
    result
}

fn install_new(
    out: &Out,
    at: &Path,
    manager: &str,
    search: &str,
    package: &Value,
    prepare: &dyn Fn(&mut Command),
) -> Result<(), Box<DeployError>> {
    let failed = |reason: &str, detail: String| failure("build_failed", "build", reason, detail);
    let program = search.split(':').map(|d| Path::new(d).join(manager)).find(|p| p.is_file());
    let Some(program) = program else {
        return Err(failed(
            "toolchain_missing",
            format!("This server does not have {manager} for this version of Node.js."),
        ));
    };
    let locked = |f: &str| at.join(f).is_file();
    let mut c = out.command(&program);
    match manager {
        "yarn" => {
            let newer = package["packageManager"].as_str().and_then(|p| p.strip_prefix("yarn@"));
            if newer.is_some_and(|v| !v.starts_with("0.") && !v.starts_with("1.")) && !brings_yarn(at) {
                return Err(failed(
                    "toolchain_missing",
                    "The application asks for a newer Yarn than version 1. Put that Yarn into the repository (“yarnPath” in .yarnrc.yml).".into(),
                ));
            }
            c.args(["install", if locked("yarn.lock") { "--frozen-lockfile" } else { "--no-lockfile" }]);
            c.args(["--production=false", "--non-interactive"]);
            if brings_yarn(at) {
                c = out.command(&program);
                c.arg("install");
            }
        }
        "pnpm" => {
            // Its packages are links into a store, which must be the account's own.
            c.args([
                "install",
                if locked("pnpm-lock.yaml") { "--frozen-lockfile" } else { "--no-lockfile" },
                "--prod=false",
            ]);
        }
        "npm" => {
            if locked("package-lock.json") || locked("npm-shrinkwrap.json") {
                c.arg("ci");
            } else {
                c.args(["install", "--no-package-lock"]);
            }
            c.args(["--include=dev", "--no-fund", "--no-audit"]);
        }
        other => return Err(failed("toolchain_missing", format!("This server does not have {other}."))),
    }
    prepare(&mut c);
    let from = out.log_size();
    let status = c.status().map_err(|e| failed("worker_exception", say("start the installation of packages")(e)))?;
    if status.success() {
        return Ok(());
    }
    if let Some(needs) = out.log_from(from).as_deref().and_then(|t| too_old(t, package)) {
        let who = needs.package.as_deref().unwrap_or("The application");
        let mut e = failed("engine_mismatch", format!("{who} needs Node.js {}.", needs.range));
        e.needs = Some(needs);
        return Err(e);
    }
    Err(failed(reason(status), format!("{manager} could not install the packages. It ended with {}.", ending(status))))
}

fn brings_yarn(at: &Path) -> bool {
    fs::read_to_string(at.join(".yarnrc.yml")).is_ok_and(|t| t.lines().any(|l| l.starts_with("yarnPath:")))
}

/// Yarn 1 says: `error x@1.0.0: The engine "node" is incompatible with this module. Expected version ">=30". Got "22.1.0"`.
fn too_old(log: &str, package: &Value) -> Option<NeedsVersion> {
    let line = log.lines().find(|l| l.contains("The engine \"node\" is incompatible"))?;
    let named = line.trim_start().strip_prefix("error ")?.split(": ").next()?;
    let range: String = line.split("Expected version \"").nth(1)?.split('"').next()?.chars().take(200).collect();
    let name = named.rsplit_once('@').map_or(named, |p| p.0);
    let own = name.is_empty() || package["name"].as_str() == Some(name);
    Some(NeedsVersion { package: (!own).then(|| name.chars().take(200).collect()), range })
}

/// Copies what the build made to where the web server reads it, and changes it at once.
fn publish(out: &Out, dir: &Path, from: &Path) -> Result<(), Box<DeployError>> {
    let failed = |e: io::Error| failure("internal_error", "output", "worker_exception", say("publish the files")(e));
    if !from.is_dir() {
        return Err(failure(
            "missing_output",
            "output",
            "missing",
            "The build did not make the folder that the application is shown from. Check its output folder.",
        ));
    }
    let (new, now, old) = (dir.join("site.new"), dir.join("site"), dir.join("site.old"));
    clear(&new).and_then(|()| clear(&old)).map_err(failed)?;
    copy(from, &new, 0).map_err(failed)?;
    if now.exists() {
        fs::rename(&now, &old).map_err(failed)?;
    }
    if let Err(e) = fs::rename(&new, &now) {
        let _ = fs::rename(&old, &now);
        return Err(failed(e));
    }
    if let Err(e) = clear(&old) {
        out.note(&say("remove the old files")(e));
    }
    Ok(())
}

/// Files that nobody else should see are not copied: variables, the repository, packages.
fn copy(from: &Path, to: &Path, depth: usize) -> io::Result<()> {
    if depth > 50 {
        return Err(io::Error::other("the folders are nested too deeply"));
    }
    folder(to, 0o755)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let name = entry.file_name();
        let text = name.to_string_lossy();
        if text == "node_modules" || (text.starts_with('.') && ![".well-known", ".htaccess"].contains(&&*text)) {
            continue;
        }
        let (source, target) = (entry.path(), to.join(&name));
        // Follows links, as the customer.
        let Ok(kind) = fs::metadata(&source) else { continue };
        if kind.is_dir() {
            copy(&source, &target, depth + 1)?;
        } else if kind.is_file() {
            fs::copy(&source, &target).map_err(|e| io::Error::new(e.kind(), format!("“{text}”: {e}")))?;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o644))?;
        }
    }
    Ok(())
}

// ---- the rest ----

fn remove(dir: &Path) -> Done {
    if !dir.exists() {
        return Ok(());
    }
    let mut aside = dir.as_os_str().to_owned();
    aside.push(".bak");
    clear(Path::new(&aside)).and_then(|()| fs::rename(dir, &aside)).map_err(say("move the application's folder aside"))
}

fn tail(path: &Path, lines: usize) -> Done<Vec<String>> {
    let read = || -> io::Result<Vec<u8>> {
        if !fs::metadata(path)?.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();
        file.seek(SeekFrom::Start(size.saturating_sub(TAIL)))?;
        let mut text = Vec::new();
        file.take(TAIL).read_to_end(&mut text)?;
        Ok(text)
    };
    match read() {
        Ok(text) => {
            let text = String::from_utf8_lossy(&text);
            let all: Vec<&str> = text.lines().collect();
            Ok(all[all.len().saturating_sub(lines)..].iter().map(|l| (*l).to_owned()).collect())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(say("read the log")(e)),
    }
}

/// Asks like a visitor, and for a program also whether it takes connections.
fn probe(out: &Out, address: &str, socket: Option<&str>) -> Probe {
    let listening = socket.map(|s| forward::reach(Path::new(s)).is_ok());
    if listening == Some(false) {
        return Probe { listening, ..Probe::default() };
    }
    let (status, error) = visit(out, address, None);
    // A program that hangs still seems to take connections, because the system takes them for it.
    let hangs = status.is_none() && socket.is_some_and(|s| visit(out, "http://localhost/", Some(s)).0.is_none());
    Probe { listening: listening.map(|l| l && !hangs), status, error }
}

/// The code of the answer, or why none came. With a socket, not through the web server.
fn visit(out: &Out, address: &str, socket: Option<&str>) -> (Option<u16>, Option<String>) {
    let mut c = out.command("/usr/bin/curl");
    if let Some(s) = socket {
        c.args(["--unix-socket", s]);
    }
    let answer = c
        .args(["--silent", "--show-error", "--max-time", "15", "--output", "/dev/null"])
        .args(["--proto", "=http,https", "--write-out", "%{http_code}", "--", address])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    match answer {
        Ok(a) => {
            let code: u16 = String::from_utf8_lossy(&a.stdout).trim().parse().unwrap_or(0);
            let why = String::from_utf8_lossy(&a.stderr);
            let why = why.lines().next().unwrap_or("No answer came.").trim_start_matches("curl: ").to_owned();
            ((code > 0).then_some(code), (code == 0).then_some(why))
        }
        Err(e) => (None, Some(say("ask the website")(e))),
    }
}

/// The program that loads our file into every Node.js process of an application.
pub fn preload() -> String {
    format!("--require \"{}\"", users::files().join("weblisten.cjs").display())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in files {
            let path = dir.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        dir
    }

    #[test]
    fn sources_are_recognized() {
        let of = |files: &[(&str, &str)]| detect(source(files).path());
        let next = of(&[
            (
                "package.json",
                r#"{"dependencies":{"next":"1","react":"1"},"scripts":{"build":"next build","start":"next start"},
                    "engines":{"node":">=20"}}"#,
            ),
            ("yarn.lock", ""),
        ]);
        assert_eq!((next.framework.as_deref(), next.category), (Some("nextjs"), Category::Server));
        assert_eq!(next.startup_command.as_deref(), Some("yarn run start"));
        assert_eq!((next.confidence, next.range.as_deref()), (Confidence::High, Some(">=20")));
        let vite = of(&[(
            "package.json",
            r#"{"packageManager":"pnpm@9.1.0","devDependencies":{"vite":"5"},"scripts":{"build":"vite build"}}"#,
        )]);
        assert_eq!((vite.category, vite.output_dir.as_deref()), (Category::Static, Some("dist")));
        assert_eq!((vite.build_command.as_deref(), vite.startup_command), (Some("pnpm run build"), None));
        let plain = of(&[("package.json", "{}"), ("server.js", "")]);
        assert_eq!((plain.category, plain.startup_command.as_deref()), (Category::Server, Some("node server.js")));
        let pages = of(&[("index.html", "")]);
        assert_eq!((pages.category, pages.output_dir.as_deref()), (Category::Static, Some(".")));
        assert_eq!(of(&[]).confidence, Confidence::None);
        // Nobody can bring a command in through the name of a file.
        let sly = of(&[("package.json", r#"{"main":"a.js; id"}"#), ("a.js; id", "")]);
        assert_eq!(sly.startup_command, None);
        let angular = of(&[
            ("package.json", r#"{"name":"x","dependencies":{"@angular/core":"1"},"scripts":{"build":"ng build"}}"#),
            (
                "angular.json",
                r#"{"projects":{"x":{"architect":{"build":{"builder":"@angular/build:application","options":{}}}}}}"#,
            ),
        ]);
        assert_eq!(angular.output_dir.as_deref(), Some("dist/x/browser"));
    }

    #[test]
    fn the_answers_of_git_and_yarn_get_their_names() {
        assert_eq!(refused("Host key verification failed.\nfatal: x").0, "source_host_key_failed");
        assert_eq!(refused("git@x: Permission denied (publickey).").0, "source_auth_failed");
        assert_eq!(refused("fatal: could not read Username for 'https://x'").0, "source_credentials_required");
        assert_eq!(refused("fatal: repository 'x' does not appear to be a git repository").0, "source_invalid");
        let log = "error old@1.0.0: The engine \"node\" is incompatible with this module. Expected version \"<9\". Got \"22.1.0\"";
        let needs = too_old(log, &serde_json::json!({ "name": "mine" })).unwrap();
        assert_eq!((needs.package.as_deref(), needs.range.as_str()), (Some("old"), "<9"));
        assert_eq!(too_old(log, &serde_json::json!({ "name": "old" })).unwrap().package, None);
    }

    #[test]
    fn secrets_are_not_published() {
        let from = source(&[("a/index.html", "x"), (".env", "S=1"), (".git/config", "x"), ("node_modules/x/y", "x")]);
        std::os::unix::fs::symlink("nowhere", from.path().join("broken")).unwrap();
        let to = tempfile::tempdir().unwrap();
        let to = to.path().join("site");
        copy(from.path(), &to, 0).unwrap();
        let all: Vec<_> = fs::read_dir(&to).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(all, ["a"]);
        assert_eq!(fs::read_to_string(to.join("a/index.html")).unwrap(), "x");
    }
}
