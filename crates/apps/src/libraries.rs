//! Perl modules of CPAN and packages of PEAR, in the customer's home.

use crate::work::{Done, Out, say};
use panelkeel_proto::apps::{Language, Library};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, SystemTime};

const CPAN: &str = "https://www.cpan.org";
const MOST_FOUND: usize = 200;
/// How old the list of all Perl modules may be.
const LIST_LIFE: Duration = Duration::from_secs(86_400);
const NO_LIST: &str = "The list of modules could not be loaded from www.cpan.org. Try again later.";

fn perl(home: &Path) -> PathBuf {
    home.join("perl5")
}

pub fn list(out: &Out, language: Language) -> Done<Vec<Library>> {
    match language {
        Language::Perl => Ok(perl_modules(&perl(&out.home).join("lib/perl5"))),
        Language::Php if !out.home.join(".pearrc").exists() => Ok(Vec::new()),
        Language::Php => Ok(packages(&pear_says(out, &["-q", "list", "-c", "pear.php.net"])?, false)),
    }
}

/// cpanm leaves a note about each module that it installed, also after its removal.
fn perl_modules(lib: &Path) -> Vec<Library> {
    let folders = |p: &Path| fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path()).take(10_000);
    let mut found: BTreeMap<String, (SystemTime, String)> = BTreeMap::new();
    for machine in folders(lib) {
        for note in folders(&machine.join(".meta")) {
            let file = note.join("install.json");
            let changed = fs::metadata(&file).and_then(|m| m.modified());
            let Ok(at) = changed else { continue };
            let Some(about) = fs::read(&file).ok().and_then(|t| serde_json::from_slice::<Value>(&t).ok()) else {
                continue;
            };
            let Some(name) = about["name"].as_str() else { continue };
            let module = format!("{}.pm", name.replace("::", "/"));
            let there = lib.join(&module).is_file() || machine.join(&module).is_file();
            if there && found.get(name).is_none_or(|f| f.0 < at) {
                found.insert(name.into(), (at, about["version"].as_str().unwrap_or_default().into()));
            }
        }
    }
    found.into_iter().map(|(name, (_, version))| Library { name, version, about: String::new() }).collect()
}

pub fn find(out: &Out, language: Language, text: &str) -> Done<Vec<Library>> {
    if language == Language::Php {
        prepare(out)?;
        return Ok(packages(&pear_says(out, &["-q", "search", "-c", "pear.php.net", text])?, true));
    }
    let list = perl_list(out)?;
    let mut unpack = out.command("/usr/bin/gzip");
    let mut child = unpack.arg("-dc").arg(&list).stdout(Stdio::piped()).spawn().map_err(say("read the list"))?;
    let wanted = text.to_ascii_lowercase();
    let mut all: Vec<Library> = Vec::new();
    if let Some(lines) = child.stdout.take() {
        // After an empty line: name, version and archive.
        let lines = BufReader::new(lines).split(b'\n').map_while(Result::ok);
        for line in lines.skip_while(|l| !l.is_empty()) {
            let line = String::from_utf8_lossy(&line);
            let mut words = line.split_whitespace();
            let (Some(name), Some(version)) = (words.next(), words.next()) else { continue };
            if name.to_ascii_lowercase().contains(&wanted) {
                let version = if version == "undef" { "" } else { version };
                all.push(Library { name: name.into(), version: version.into(), about: String::new() });
            }
        }
    }
    if !child.wait().is_ok_and(|s| s.success()) {
        let _ = fs::remove_file(&list);
        return Err(NO_LIST.into());
    }
    // The closest names first.
    let rank = |l: &Library| {
        let name = l.name.to_ascii_lowercase();
        (name != wanted, !name.starts_with(&wanted), name.len())
    };
    all.sort_by_cached_key(rank);
    all.truncate(MOST_FOUND);
    Ok(all)
}

/// All modules of CPAN, about two megabytes. One copy a day is enough.
fn perl_list(out: &Out) -> Done<PathBuf> {
    let folder = out.home.join(".panelkeel");
    let (list, new) = (folder.join("perl-modules.gz"), folder.join("perl-modules.new"));
    let age = fs::metadata(&list).and_then(|m| m.modified()).ok().and_then(|t| t.elapsed().ok());
    if age.is_some_and(|a| a < LIST_LIFE) {
        return Ok(list);
    }
    fs::create_dir_all(&folder).map_err(say("make a folder"))?;
    let address = format!("{CPAN}/modules/02packages.details.txt.gz");
    let mut load = out.command("/usr/bin/curl");
    load.args(["-sSf", "--proto", "=https", "--max-time", "100", "--max-filesize", "20000000", "-o"]);
    out.run(load.arg(&new).arg("--").arg(address), NO_LIST)?;
    fs::rename(&new, &list).map_err(say("save the list"))?;
    Ok(list)
}

pub fn change(out: &Out, language: Language, name: &str, remove: bool) -> Done {
    // Both programs also call it a success if they removed nothing.
    let there = || Ok::<_, String>(list(out, language)?.iter().any(|l| l.name.eq_ignore_ascii_case(name)));
    if remove && !there()? {
        return Err(format!("{name} is not installed."));
    }
    out.step(&format!("{} {name}", if remove { "Removing" } else { "Installing" }));
    match (language, remove) {
        (Language::Perl, false) => {
            let mut install = out.command("/usr/bin/cpanm");
            // Its tests can take longer than the installation, and need modules of their own.
            install.args(["--notest", "--from", CPAN, "--local-lib"]).arg(perl(&out.home)).arg(name);
            out.run(
                &mut install,
                "The module could not be installed. The log says why. Some modules need a compiler, which the \
                 administrator would have to install.",
            )
        }
        (Language::Perl, true) => {
            let mut remove = out.command("/usr/bin/cpanm");
            remove.args(["--uninstall", "--force", "--local-lib"]).arg(perl(&out.home)).arg(name);
            out.run(&mut remove, "The module could not be removed. The log says why.")
        }
        (Language::Php, false) => {
            prepare(out)?;
            // An installed one stays without the word "upgrade", and a new one needs it no less.
            let mut install = pear(out);
            install.args(["upgrade", "--force", "--onlyreqdeps", "--", &format!("pear.php.net/{name}")]);
            out.run(&mut install, "The package could not be installed. The log says why.")
        }
        (Language::Php, true) => {
            let mut remove = pear(out);
            remove.args(["uninstall", "--", &format!("pear.php.net/{name}")]);
            const KEPT: &str = "The package could not be removed. The log says why. Does another one need it?";
            out.run(&mut remove, KEPT)?;
            if there()? { Err(KEPT.into()) } else { Ok(()) }
        }
    }
}

fn pear(out: &Out) -> std::process::Command {
    out.command("/usr/bin/pear")
}

/// Everything of PEAR goes to `~/pear`. A file that is there already says where the customer wants it.
fn prepare(out: &Out) -> Done {
    let settings = out.home.join(".pearrc");
    if settings.exists() {
        return Ok(());
    }
    let mut make = pear(out);
    out.run(make.arg("config-create").arg(&out.home).arg(&settings), "The folder for packages could not be made.")
}

fn pear_says(out: &Out, args: &[&str]) -> Done<String> {
    let answer = pear(out).args(args).stdout(Stdio::piped()).output().map_err(say("start PEAR"))?;
    let text = String::from_utf8_lossy(&answer.stdout).into_owned();
    // It also calls it a failure if nothing was found.
    if answer.status.success() || text.to_lowercase().contains("no packages") {
        return Ok(text);
    }
    Err("PEAR gave no answer. Try again later.".into())
}

/// The lines of a table after its title: name and version, and after a search the installed version and a text.
fn packages(text: &str, search: bool) -> Vec<Library> {
    let lines = text.lines().skip_while(|l| !l.to_ascii_uppercase().starts_with("PACKAGE ")).skip(1);
    let mut all: Vec<Library> = Vec::new();
    for line in lines {
        // A long text goes on in the next line.
        if line.starts_with(' ') {
            if let (true, Some(last)) = (search, all.last_mut()) {
                last.about += &format!(" {}", line.trim());
            }
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let [name, version, rest @ ..] = &words[..] else { continue };
        // Undocumented: `1.2.0 (stable)`, and the installed version if there is one.
        let about = rest.iter().skip_while(|w| w.starts_with('(') || w.starts_with(|c: char| c.is_ascii_digit()));
        let about = if search { about.copied().collect::<Vec<_>>().join(" ") } else { String::new() };
        all.push(Library { name: (*name).into(), version: (*version).into(), about });
    }
    all.truncate(MOST_FOUND);
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_of_pear() {
        let list = "INSTALLED PACKAGES, CHANNEL PEAR.PHP.NET:\n=========\nPACKAGE     VERSION STATE\nArchive_Tar 1.4.14  stable\nMail 2.0.0 beta\n";
        let all = packages(list, false);
        assert_eq!(
            all.iter().map(|l| (&*l.name, &*l.version)).collect::<Vec<_>>(),
            [("Archive_Tar", "1.4.14"), ("Mail", "2.0.0")]
        );
        let found = "MATCHED PACKAGES, CHANNEL PEAR.PHP.NET:\n====\nPACKAGE STABLE/(LATEST) LOCAL DESCRIPTION\nMail    2.0.0 (stable)  1.1.0 Class that provides multiple\n                              interfaces for sending emails\nMail_Mime 1.10 (stable) Creates mails\n";
        let all = packages(found, true);
        assert_eq!(
            (&*all[0].version, &*all[0].about),
            ("2.0.0", "Class that provides multiple interfaces for sending emails")
        );
        assert_eq!((&*all[1].name, &*all[1].about), ("Mail_Mime", "Creates mails"));
        assert!(packages("(no packages installed from channel pear.php.net)\n", false).is_empty());
    }
}
