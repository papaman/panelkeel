//! What is in a repository and what was there before, for reading.

use crate::git::git;
use crate::work::{Done, Out};
use panelkeel_proto::apps::{Commit, Entry, EntryKind, History, Read};
use std::io::Read as _;
use std::path::Path;
use std::process::Stdio;

const COMMITS: usize = 50;
const NAMES: usize = 1000;
const ENTRIES: usize = 5000;
/// Of a file or of the changes in a commit.
const TEXT: u64 = 512 << 10;
/// Of a list. Longer ones lose their end.
const LIST: u64 = 2 << 20;

struct Text {
    bytes: Vec<u8>,
    cut: bool,
}

impl Text {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.bytes).into_owned()
    }
}

/// What Git says, up to a size. Nothing if it fails.
fn ask(out: &Out, root: &Path, args: &[&str], most: u64) -> Option<Text> {
    let mut child = git(out, Some(root))
        // A path is a name, and never a pattern. Neither does a repository choose programs that show its changes.
        .env("GIT_LITERAL_PATHSPECS", "1")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut bytes = Vec::new();
    let read = child.stdout.take()?.take(most + 1).read_to_end(&mut bytes);
    let cut = bytes.len() as u64 > most;
    if cut {
        // It has more to say, which nobody reads.
        let _ = child.kill();
        bytes.truncate(most as usize);
    }
    let good = child.wait().is_ok_and(|s| s.success());
    (read.is_ok() && (good || cut)).then_some(Text { bytes, cut })
}

/// The number of the commit that a name means, so that no name goes to the other questions.
fn commit(out: &Out, root: &Path, at: &str) -> Option<String> {
    let name = format!("{}^{{commit}}", if at.is_empty() { "HEAD" } else { at });
    let found = ask(out, root, &["rev-parse", "--verify", "--quiet", "--end-of-options", &name], 200)?;
    let id = found.text().trim().to_owned();
    (id.len() >= 40 && id.bytes().all(|b| b.is_ascii_hexdigit())).then_some(id)
}

/// Two zeros end a commit. The letters keep an empty part from looking like that.
const FORMAT: &str = "--format=%H%x00%an <%ae>%x00%ct%x00p%P%x00m%B%x00%x00";

/// The parts of one commit: number, author, time, those before it, and the message.
fn read_commit(text: &str) -> Option<(Commit, Vec<String>)> {
    let mut parts = text.splitn(5, '\0');
    let (identifier, author, date) = (parts.next()?.into(), parts.next()?.into(), parts.next()?.parse().ok()?);
    let parents = parts.next()?.strip_prefix('p')?.split(' ').filter(|p| !p.is_empty()).map(str::to_owned).collect();
    let message = parts.next()?.strip_prefix('m')?.trim_end().chars().take(2000).collect();
    Some((Commit { identifier, author, date, message }, parents))
}

pub fn read(out: &Out, root: &Path, what: &Read) -> Done<History> {
    let missing = |at: &str| match at {
        "" => "The repository has no commits.".to_owned(),
        _ => format!("There is no branch, tag or commit “{at}”."),
    };
    match what {
        Read::Names => {
            let names = |place: &str, sort: &str| {
                let args = ["for-each-ref", &format!("--count={NAMES}"), sort, "--format=%(refname)", place];
                let all = ask(out, root, &args, LIST).map(|t| t.text()).unwrap_or_default();
                all.lines().filter_map(|l| l.strip_prefix(place)).map(str::to_owned).collect()
            };
            Ok(History::Names {
                branches: names("refs/heads/", "--sort=refname"),
                tags: names("refs/tags/", "--sort=-creatordate"),
            })
        }
        Read::Commits { at, path, find, skip } => {
            let Some(id) = commit(out, root, at) else {
                // A new repository is empty, which is not a mistake.
                return match at.as_str() {
                    "" => Ok(History::Commits { commits: Vec::new(), more: false }),
                    _ => Err(missing(at)),
                };
            };
            let (count, skip) = (format!("--max-count={}", COMMITS + 1), format!("--skip={skip}"));
            let grep = format!("--grep={find}");
            let mut args = vec!["log", "--no-color", "--no-show-signature", FORMAT, &count, &skip];
            if !find.is_empty() {
                args.extend(["--fixed-strings", "--regexp-ignore-case", &grep]);
            }
            args.extend([id.as_str(), "--"]);
            if !path.is_empty() {
                args.push(path);
            }
            let text = ask(out, root, &args, LIST).ok_or("Git could not read the commits.")?.text();
            let mut commits: Vec<Commit> =
                text.split("\0\0").filter_map(|c| read_commit(c.trim_start_matches('\n'))).map(|c| c.0).collect();
            let more = commits.len() > COMMITS;
            commits.truncate(COMMITS);
            Ok(History::Commits { commits, more })
        }
        Read::Commit { at } => {
            let id = commit(out, root, at).ok_or_else(|| missing(at))?;
            let args = ["show", "--no-color", "--no-show-signature", "--no-patch", FORMAT, &id, "--"];
            let about = ask(out, root, &args, LIST).ok_or("Git could not read the commit.")?.text();
            let (commit, parents) =
                about.split("\0\0").find_map(read_commit).ok_or("Git could not read the commit.")?;
            // Against the first one before it, so that a merge shows what it brought.
            let args = [
                "show",
                "--no-color",
                "--no-show-signature",
                "--no-ext-diff",
                "--no-textconv",
                "--first-parent",
                "--diff-merges=first-parent",
                "--find-renames",
                "--format=",
                "--stat=100",
                "--patch",
                &id,
                "--",
            ];
            let changes = ask(out, root, &args, TEXT).ok_or("Git could not read the changes.")?;
            Ok(History::Commit { commit, parents, changes: changes.text(), cut: changes.cut })
        }
        Read::Folder { at, path } => {
            let id = commit(out, root, at).ok_or_else(|| missing(at))?;
            let path = path.trim_matches('/');
            let place = if path.is_empty() { id } else { format!("{id}:{path}") };
            let list = ask(out, root, &["ls-tree", "-z", "-l", &place], LIST);
            let list = list.ok_or_else(|| format!("There is no folder “{path}” at this point."))?.text();
            let mut all: Vec<Entry> = list.split_terminator('\0').filter_map(entry).take(ENTRIES).collect();
            all.sort_by_key(|e| e.kind != EntryKind::Folder);
            Ok(History::Folder(all))
        }
        Read::File { at, path } => {
            let id = commit(out, root, at).ok_or_else(|| missing(at))?;
            let place = format!("{id}:{}", path.trim_matches('/'));
            let missing = || format!("There is no file “{path}” at this point.");
            let size = ask(out, root, &["cat-file", "-s", &place], 100).ok_or_else(missing)?;
            let size = size.text().trim().parse().map_err(|_| missing())?;
            let found = ask(out, root, &["cat-file", "blob", &place], TEXT).ok_or_else(missing)?;
            let text = if found.cut || found.bytes.contains(&0) { None } else { String::from_utf8(found.bytes).ok() };
            Ok(History::File { size, text })
        }
    }
}

/// `100644 blob 0123… 42<tab>name`
fn entry(line: &str) -> Option<Entry> {
    let (about, name) = line.split_once('\t')?;
    let about: Vec<&str> = about.split_whitespace().collect();
    let kind = match (*about.first()?, *about.get(1)?) {
        ("120000", _) => EntryKind::Link,
        (_, "tree") => EntryKind::Folder,
        (_, "commit") => EntryKind::Module,
        _ => EntryKind::File,
    };
    Some(Entry { name: name.into(), kind, size: about.get(3).and_then(|s| s.parse().ok()) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn a_repository_tells_its_history() {
        let home = std::env::temp_dir().join(format!("panelkeel-history-{}", std::process::id()));
        let root = home.join("code");
        std::fs::create_dir_all(root.join("a b")).unwrap();
        let run = |args: &[&str]| {
            let mut git = Command::new("git");
            git.arg("-C").arg(&root).args(["-c", "user.name=A <x>", "-c", "user.email=a@x"]).args(args);
            let done = git.env("GIT_CONFIG_GLOBAL", "/dev/null").output().unwrap();
            assert!(done.status.success(), "{args:?}: {}", String::from_utf8_lossy(&done.stderr));
        };
        let out = Out::silent(&home);
        let read = |what: Read| super::read(&out, &root, &what);
        let s = str::to_owned;
        run(&["init", "-q", "-b", "main"]);
        let log =
            |at: &str, path: &str, find: &str, skip| Read::Commits { at: s(at), path: s(path), find: s(find), skip };
        assert_eq!(read(log("", "", "", 0)).unwrap(), History::Commits { commits: vec![], more: false });
        assert!(read(log("gone", "", "", 0)).is_err());
        std::fs::write(root.join("a b/x"), "one\n").unwrap();
        std::fs::write(root.join("bin"), b"\0\x01").unwrap();
        // A pattern in a name stays a name.
        std::fs::write(root.join("*"), "star\n").unwrap();
        run(&["add", "."]);
        run(&["commit", "-qm", "First [one]\n\nMore\n\ntext"]);
        run(&["tag", "v1"]);
        for n in 0..60 {
            run(&["commit", "-q", "--allow-empty", "-m", &format!("Empty {n}")]);
        }
        run(&["checkout", "-qb", "side"]);
        std::fs::write(root.join("a b/x"), "two\n").unwrap();
        run(&["commit", "-qam", "Second"]);

        let commits = |what| match read(what).unwrap() {
            History::Commits { commits, more } => (commits, more),
            _ => panic!(),
        };
        let (all, more) = commits(log("", "", "", 0));
        assert_eq!((all.len(), more, all[0].message.as_str()), (50, true, "Second"));
        assert_eq!(all[0].author, "A x <a@x>");
        assert_eq!(commits(log("main", "", "", 50)).0.len(), 11);
        assert_eq!(commits(log("", "a b", "", 0)).0.len(), 2);
        assert_eq!(commits(log("", "*", "", 0)).0.len(), 1);
        let (found, _) = commits(log("", "", "first [ONE]", 0));
        assert_eq!(found[0].message, "First [one]\n\nMore\n\ntext");

        assert_eq!(
            read(Read::Names).unwrap(),
            History::Names { branches: vec![s("main"), s("side")], tags: vec![s("v1")] }
        );
        let Ok(History::Commit { commit, parents, changes, cut }) = read(Read::Commit { at: s("side") }) else {
            panic!()
        };
        assert_eq!((commit.message.as_str(), parents.len(), cut), ("Second", 1, false));
        assert!(changes.contains("-one\n+two\n"), "{changes}");
        let Ok(History::Folder(all)) = read(Read::Folder { at: s("v1"), path: s("") }) else { panic!() };
        let names: Vec<_> = all.iter().map(|e| (e.name.as_str(), e.kind, e.size)).collect();
        let (folder, file) = (EntryKind::Folder, EntryKind::File);
        assert_eq!(names, [("a b", folder, None), ("*", file, Some(5)), ("bin", file, Some(2))]);
        let file = |at: &str, path: &str| read(Read::File { at: s(at), path: s(path) });
        assert_eq!(file("v1", "a b/x").unwrap(), History::File { size: 4, text: Some(s("one\n")) });
        assert_eq!(file("", "bin").unwrap(), History::File { size: 2, text: None });
        assert!(file("", "gone").is_err() && file("", "../../etc/passwd").is_err());
        assert!(read(Read::Commit { at: s("--output=x") }).is_err() && !root.join("x").exists());
        std::fs::remove_dir_all(home).unwrap();
    }
}
