//! Which files root may run or serve: those that only root can change.

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// The real path, if root owns it and every folder and link on the way, and
/// nobody else may write to any of them. Then nobody else can swap it later.
pub fn trusted(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return refuse(path, "is not an absolute path");
    }
    let mut at = PathBuf::from("/");
    owned(&at)?;
    let mut left: Vec<OsString> = parts(path);
    let mut links = 0;
    while let Some(name) = left.pop() {
        if name == ".." {
            at.pop();
            continue;
        }
        let next = at.join(name);
        let found = owned(&next)?;
        if found.is_symlink() {
            links += 1;
            if links > 40 {
                return refuse(path, "has too many links");
            }
            let target = fs::read_link(&next)?;
            if target.is_absolute() {
                at = "/".into();
            }
            left.extend(parts(&target));
            continue;
        }
        if !left.is_empty() && !found.is_dir() {
            return refuse(&next, "is not a folder");
        }
        at = next;
    }
    Ok(at)
}

/// The same for a file that can be started.
pub fn trusted_program(path: &Path) -> io::Result<PathBuf> {
    let real = trusted(path)?;
    let found = fs::metadata(&real)?;
    if !found.is_file() || found.permissions().mode() & 0o111 == 0 {
        return refuse(&real, "is not a program");
    }
    Ok(real)
}

/// Last part first.
fn parts(path: &Path) -> Vec<OsString> {
    let names = path.components().filter_map(|c| match c {
        Component::Normal(n) => Some(n.to_owned()),
        Component::ParentDir => Some("..".into()),
        _ => None,
    });
    let mut all: Vec<_> = names.collect();
    all.reverse();
    all
}

fn owned(path: &Path) -> io::Result<fs::Metadata> {
    let found = fs::symlink_metadata(path)?;
    if found.uid() != 0 {
        return refuse(path, "does not belong to root");
    }
    // The mode of a link means nothing.
    if !found.is_symlink() && found.permissions().mode() & 0o022 != 0 {
        return refuse(path, "can be changed by others than root");
    }
    Ok(found)
}

fn refuse<T>(path: &Path, why: &str) -> io::Result<T> {
    Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{} {why}", path.display())))
}
