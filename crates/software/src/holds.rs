//! Versions of PHP that are being installed or removed. Until that has ended,
//! the broker acts as if they were not there, because half of one cannot run a website.

use std::fs::{self, DirBuilder};
use std::io::{self, ErrorKind};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

fn place(version: &str) -> PathBuf {
    crate::folder().join(format!("php-{version}.busy"))
}

pub fn is_held(version: &str) -> bool {
    place(version).exists()
}

pub fn all() -> io::Result<Vec<String>> {
    let files = match fs::read_dir(crate::folder()) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
        files => files?,
    };
    let version =
        |f: fs::DirEntry| Some(f.file_name().to_str()?.strip_prefix("php-")?.strip_suffix(".busy")?.to_owned());
    Ok(files.flatten().filter_map(version).collect())
}

pub fn hold(version: &str) -> io::Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(crate::folder())?;
    fs::write(place(version), b"")
}

pub fn release(version: &str) -> io::Result<()> {
    match fs::remove_file(place(version)) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}
