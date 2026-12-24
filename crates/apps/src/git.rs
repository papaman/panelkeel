//! Repositories, with the customer's own Git.

use crate::work::{Done, Out, say};
use panelkeel_proto::apps::{Commit, RepositoryState, Source};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

/// The file with the steps of a deployment. The name is part of the documented interface.
const STEPS: &str = ".cpanel.yml";

/// Runs after a push, inside of `.git`. `GIT_DIR` is unset first, because with it
/// Git takes that folder for the repository's own.
const HOOK: &str = r#"#!/bin/sh
# Made by PanelKeel: deploys what was pushed, if the repository says how.
unset GIT_DIR
root=$(cd .. && git rev-parse --show-toplevel) || exit 1
if [ -f "$root/.cpanel.yml" ]; then
    exec /usr/bin/uapi VersionControlDeployment create repository_root="$root"
fi
"#;

pub fn git(out: &Out, root: Option<&Path>) -> Command {
    let mut command = out.command("/usr/bin/git");
    if let Some(root) = root {
        command.arg("-C").arg(root);
    }
    command
        // Nobody is there to answer.
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_SSH_COMMAND", "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new");
    command
}

fn ask(out: &Out, root: &Path, args: &[&str]) -> Option<String> {
    let answer = git(out, Some(root)).args(args).stdout(Stdio::piped()).stderr(Stdio::null()).output().ok()?;
    let text = String::from_utf8_lossy(&answer.stdout).trim_end().to_owned();
    answer.status.success().then_some(text)
}

pub fn create(out: &Out, root: &Path, source: Option<&Source>) -> Done {
    let existed = root.exists();
    // Without the check, Git would find a repository further up.
    if root.join(".git").exists() || (root.join("HEAD").is_file() && root.join("objects").is_dir()) {
        if source.is_some() {
            return Err("The folder has a repository already. Add it without an address to clone from.".into());
        }
        if ask(out, root, &["rev-parse", "--git-dir"]).is_none() {
            return Err("The folder has a .git, but Git cannot read it.".into());
        }
        out.step("Adding the repository that is in the folder");
        return prepare(out, root);
    }
    fs::create_dir_all(root).map_err(say("make the folder"))?;
    if fs::read_dir(root).map_err(say("read the folder"))?.next().is_some() {
        return Err("The folder has files, but no repository. Choose an empty or a new folder.".into());
    }
    let made = match source {
        Some(s) => {
            out.step("Cloning the repository");
            out.run(
                git(out, None).args(["clone", "--origin", &s.remote_name, "--", &s.url]).arg(root),
                "Git could not clone the repository. The log says why.",
            )
        }
        None => {
            out.step("Making an empty repository");
            out.run(git(out, None).args(["init", "--"]).arg(root), "Git could not make the repository.")
        }
    };
    let made = made.and_then(|()| prepare(out, root));
    if made.is_err() && !existed {
        let _ = fs::remove_dir_all(root);
    }
    made
}

/// Lets the customer push into the folder that has the files.
fn prepare(out: &Out, root: &Path) -> Done {
    let failed = "Git could not save the settings of the repository.";
    for (key, value) in [("receive.denyCurrentBranch", "updateInstead"), ("gc.auto", "0")] {
        out.run(git(out, Some(root)).args(["config", "--local", key, value]), failed)?;
    }
    let hooks = ask(out, root, &["rev-parse", "--git-path", "hooks"]).ok_or(failed)?;
    let hook = root.join(hooks).join("post-receive");
    if let Some(folder) = hook.parent() {
        fs::create_dir_all(folder).map_err(say("make the folder for hooks"))?;
    }
    // One that the customer wrote stays.
    let theirs = fs::read_to_string(&hook).is_ok_and(|t| !t.contains("Made by PanelKeel"));
    if theirs {
        out.note("The repository has its own post-receive hook, so pushing does not deploy.");
        return Ok(());
    }
    fs::write(&hook, HOOK)
        .and_then(|()| fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)))
        .map_err(say("write the hook"))
}

pub fn state(out: &Out, root: &Path) -> Option<RepositoryState> {
    let bare = ask(out, root, &["rev-parse", "--is-bare-repository"])? == "true";
    // Otherwise it is a repository further up.
    if !bare && !root.join(".git").exists() {
        return None;
    }
    let branches = branches(out, root);
    let head = head(out, root);
    Some(RepositoryState {
        branch: ask(out, root, &["symbolic-ref", "--short", "-q", "HEAD"]),
        deployable: !bare && head.is_some() && !branches.is_empty() && obstacle(out, root).is_none(),
        branches: (!bare).then_some(branches),
        head,
    })
}

/// Of the repository itself and of its source, without the source's name.
fn branches(out: &Out, root: &Path) -> Vec<String> {
    let list =
        ask(out, root, &["for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes"]).unwrap_or_default();
    let mut all: Vec<String> = list
        .lines()
        .filter_map(|l| {
            l.strip_prefix("refs/heads/").or_else(|| l.strip_prefix("refs/remotes/")?.split_once('/').map(|p| p.1))
        })
        .filter(|b| *b != "HEAD")
        .map(Into::into)
        .collect();
    all.sort();
    all.dedup();
    all
}

fn head(out: &Out, root: &Path) -> Option<Commit> {
    let text = ask(out, root, &["log", "-1", "--format=%H%x00%an <%ae>%x00%ct%x00%B"])?;
    let mut parts = text.splitn(4, '\0');
    Some(Commit {
        identifier: parts.next()?.into(),
        author: parts.next()?.into(),
        date: parts.next()?.parse().ok()?,
        message: parts.next()?.chars().take(2000).collect(),
    })
}

/// Why it cannot be deployed.
fn obstacle(out: &Out, root: &Path) -> Option<&'static str> {
    if ask(out, root, &["cat-file", "-e", &format!("HEAD:{STEPS}")]).is_none() {
        return Some("The repository has no .cpanel.yml with the steps of the deployment, or it is not committed.");
    }
    // Undocumented whether new files count. They do not change what is deployed.
    match ask(out, root, &["status", "--porcelain", "--untracked-files=no"]) {
        Some(changes) if changes.is_empty() => None,
        _ => Some("The folder has changes that are not committed."),
    }
}

pub fn update(
    out: &Out,
    root: &Path,
    branch: Option<&str>,
    rename: Option<&(String, String)>,
    source: Option<&str>,
) -> Done {
    if let Some((from, to)) = rename {
        out.run(git(out, Some(root)).args(["remote", "rename", from, to]), "Git could not rename the source.")?;
    }
    let Some(branch) = branch else { return Ok(()) };
    if let Some(source) = source {
        out.step("Fetching from the source");
        out.run(git(out, Some(root)).args(["fetch", "--prune", source]), "Git could not fetch. The log says why.")?;
    }
    if !branches(out, root).iter().any(|b| b == branch) {
        return Err(format!("There is no branch \"{branch}\"."));
    }
    if ask(out, root, &["symbolic-ref", "--short", "-q", "HEAD"]).as_deref() != Some(branch) {
        out.step("Changing the branch");
        let mut command = git(out, Some(root));
        let local = ask(out, root, &["show-ref", "--verify", &format!("refs/heads/{branch}")]).is_some();
        match source {
            Some(s) if !local => command.args(["checkout", "-b", branch, "--track", &format!("{s}/{branch}")]),
            _ => command.args(["checkout", branch, "--"]),
        };
        out.run(&mut command, "Git could not change the branch. The log says why.")?;
    }
    if let Some(source) = source {
        let theirs = format!("refs/remotes/{source}/{branch}");
        if ask(out, root, &["show-ref", "--verify", &theirs]).is_some() {
            out.run(
                git(out, Some(root)).args(["merge", "--ff-only", &theirs]),
                "The folder and its source have different commits, so Git could not update it. The log says more.",
            )?;
        }
    }
    Ok(())
}

pub fn deploy(out: &Out, root: &Path) -> Done<(String, Commit)> {
    let commit = head(out, root).ok_or("The repository has no commits.")?;
    let branch = ask(out, root, &["symbolic-ref", "--short", "-q", "HEAD"]).unwrap_or_default();
    if let Some(why) = obstacle(out, root) {
        return Err(why.into());
    }
    let text = ask(out, root, &["show", &format!("HEAD:{STEPS}")]).unwrap_or_default();
    let tasks = tasks(&text).map_err(|e| format!("The .cpanel.yml of the repository cannot be used: {e}"))?;
    out.step(&format!("Deploying {}", commit.identifier));

    // One shell for all, so that what a step exports is there for the next.
    let mut script = String::new();
    for task in &tasks {
        let quoted = format!("'{}'", task.replace('\'', r"'\''"));
        script += &format!(
            "printf '%s\\n' {quoted}\neval {quoted} || {{ echo \"This step failed with code $?.\"; exit 1; }}\n"
        );
    }
    // Not as an argument, which every account can see.
    let file = out.home.join(format!(".panelkeel/deployment-{}.sh", std::process::id()));
    let written = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&file)
        .and_then(|mut f| f.write_all(script.as_bytes()));
    let result = written.map_err(say("write the steps")).and_then(|()| {
        out.run(
            out.command("/bin/bash").arg(&file).current_dir(root),
            "A step of the deployment failed. The log says which.",
        )
    });
    let _ = fs::remove_file(&file);
    result.map(|()| (branch, commit))
}

/// The steps in the documented form of the file. A small part of YAML, because
/// nothing else is documented:
///
/// ```yaml
/// ---
/// deployment:
///   tasks:
///     - export DEPLOYPATH=/home/user/public_html/
///     - /bin/cp index.html $DEPLOYPATH
/// ```
fn tasks(text: &str) -> Result<Vec<String>, String> {
    let mut place: Vec<(usize, &str)> = Vec::new();
    let mut found: Vec<String> = Vec::new();
    let mut item_at = None;
    for (number, line) in text.lines().enumerate() {
        let body = line.trim();
        let indent = line.len() - line.trim_start().len();
        if body.is_empty() || body.starts_with('#') || (indent == 0 && (body == "---" || body == "...")) {
            continue;
        }
        let here = |what: &str| Err(format!("line {} {what}", number + 1));
        if line[..indent].contains('\t') {
            return here("is indented with a tab.");
        }
        // A step can go on in the next lines, further to the right.
        if let (Some(at), Some(last)) = (item_at, found.last_mut())
            && indent > at
        {
            last.push(' ');
            last.push_str(body);
            continue;
        }
        item_at = None;
        if let Some(task) = body.strip_prefix("- ") {
            let names: Vec<&str> = place.iter().filter(|p| p.0 <= indent).map(|p| p.1).collect();
            if names != ["deployment", "tasks"] {
                return here("has a list in an unknown place.");
            }
            found.push(task.trim().into());
            item_at = Some(indent);
        } else if let Some(name) = body.strip_suffix(':') {
            place.retain(|p| p.0 < indent);
            place.push((indent, name));
        } else {
            return here("is not understood.");
        }
    }
    if found.is_empty() {
        return Err("it has no list of deployment tasks.".into());
    }
    found.iter().map(|t| value(t).ok_or_else(|| format!("the step {t} is not understood."))).collect()
}

/// A text of YAML, with or without quotes.
fn value(text: &str) -> Option<String> {
    let rest_is_comment = |rest: &str| rest.trim().is_empty() || rest.trim_start().starts_with('#');
    let mut out = String::new();
    let mut chars = text.char_indices().peekable();
    match text.chars().next()? {
        '\'' => {
            chars.next();
            while let Some((i, c)) = chars.next() {
                match c {
                    '\'' if chars.peek().is_some_and(|n| n.1 == '\'') => {
                        chars.next();
                        out.push('\'');
                    }
                    '\'' => return rest_is_comment(&text[i + 1..]).then_some(out),
                    c => out.push(c),
                }
            }
            None
        }
        '"' => {
            chars.next();
            while let Some((i, c)) = chars.next() {
                match c {
                    '"' => return rest_is_comment(&text[i + 1..]).then_some(out),
                    '\\' => out.push(match chars.next()?.1 {
                        'n' => '\n',
                        't' => '\t',
                        c @ ('"' | '\\' | '/' | ' ') => c,
                        _ => return None,
                    }),
                    c => out.push(c),
                }
            }
            None
        }
        // Blocks of lines, lists, maps and references.
        '|' | '>' | '[' | '{' | '&' | '*' | '!' | '%' | '@' | '`' => None,
        _ => Some(text.split(" #").next()?.trim_end().into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn steps_are_read_as_documented() {
        let text = "---\ndeployment:\n  tasks:\n    - export DEPLOYPATH=/home/user/public_html/\n    # a note\n    - /bin/cp index.html $DEPLOYPATH # copy\n    - 'echo ''a: b'''\n    - \"echo \\\"x\\\"\"\n    - /bin/cp a\n        b\n";
        assert_eq!(
            tasks(text).unwrap(),
            [
                "export DEPLOYPATH=/home/user/public_html/",
                "/bin/cp index.html $DEPLOYPATH",
                "echo 'a: b'",
                "echo \"x\"",
                "/bin/cp a b"
            ]
        );
        // The list may stand below its name.
        assert_eq!(tasks("deployment:\n  tasks:\n  - ls\n").unwrap(), ["ls"]);
    }

    #[test]
    fn other_files_are_refused() {
        for bad in
            ["", "deployment:\n", "tasks:\n  - ls\n", "deployment:\n  tasks:\n    - |\n      ls\n", "a: b\n", "- ls\n"]
        {
            assert!(tasks(bad).is_err(), "{bad}");
        }
    }
}
