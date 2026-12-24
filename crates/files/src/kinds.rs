//! What a file is, from its name and its first bytes.

use panelkeel_proto::files::{Archive, Kind};

const TYPES: &[(&str, &str)] = &[
    ("7z", "application/x-7z-compressed"),
    ("avif", "image/avif"),
    ("bmp", "image/bmp"),
    ("bz2", "application/x-bzip2"),
    ("css", "text/css"),
    ("csv", "text/csv"),
    ("deb", "application/vnd.debian.binary-package"),
    ("doc", "application/msword"),
    ("docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    ("eot", "application/vnd.ms-fontobject"),
    ("gif", "image/gif"),
    ("gz", "application/gzip"),
    ("htm", "text/html"),
    ("html", "text/html"),
    ("ico", "image/x-icon"),
    ("jpeg", "image/jpeg"),
    ("jpg", "image/jpeg"),
    ("js", "text/javascript"),
    ("json", "application/json"),
    ("md", "text/markdown"),
    ("mjs", "text/javascript"),
    ("mov", "video/quicktime"),
    ("mp3", "audio/mpeg"),
    ("mp4", "video/mp4"),
    ("odt", "application/vnd.oasis.opendocument.text"),
    ("ogg", "audio/ogg"),
    ("otf", "font/otf"),
    ("pdf", "application/pdf"),
    ("php", "application/x-php"),
    ("phtml", "application/x-php"),
    ("pl", "application/x-perl"),
    ("png", "image/png"),
    ("py", "text/x-python"),
    ("rpm", "application/x-rpm"),
    ("rtf", "application/rtf"),
    ("sh", "application/x-shellscript"),
    ("sql", "application/sql"),
    ("svg", "image/svg+xml"),
    ("tar", "application/x-tar"),
    ("tbz", "application/x-bzip2"),
    ("tgz", "application/gzip"),
    ("ttf", "font/ttf"),
    ("txt", "text/plain"),
    ("wasm", "application/wasm"),
    ("wav", "audio/wav"),
    ("webm", "video/webm"),
    ("webp", "image/webp"),
    ("woff", "font/woff"),
    ("woff2", "font/woff2"),
    ("xls", "application/vnd.ms-excel"),
    ("xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    ("xml", "application/xml"),
    ("yaml", "application/yaml"),
    ("yml", "application/yaml"),
    ("zip", "application/zip"),
];

/// The type by name alone. Undocumented for names that say nothing; the
/// content decides where it was read.
pub fn mime(name: &str, kind: Kind) -> &'static str {
    match kind {
        Kind::File => {}
        Kind::Dir => return "httpd/unix-directory",
        Kind::Link => return "inode/symlink",
        Kind::Char | Kind::Block | Kind::Fifo | Kind::Socket => return "inode/special",
    }
    let ending = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    // Settings such as .htaccess, and what the server writes.
    if ["htaccess", "htpasswd", "log", "ini", "conf", "env", "gitignore"].contains(&ending.as_str()) {
        return "text/plain";
    }
    TYPES.iter().find(|(e, _)| *e == ending).map_or("application/octet-stream", |(_, t)| t)
}

/// Whether these first bytes look like text in any encoding of single bytes, or in UTF-8.
pub fn is_text(head: &[u8]) -> bool {
    !head.iter().any(|b| matches!(b, 0..=8 | 14..=26 | 28..=31 | 127))
}

pub fn describe(head: &[u8]) -> &'static str {
    const STARTS: &[(&[u8], &str)] = &[
        (b"\x89PNG\r\n\x1a\n", "PNG image data"),
        (b"\xff\xd8\xff", "JPEG image data"),
        (b"GIF8", "GIF image data"),
        (b"%PDF-", "PDF document"),
        (b"PK\x03\x04", "Zip archive data"),
        (b"PK\x05\x06", "Zip archive data (empty)"),
        (b"\x1f\x8b", "gzip compressed data"),
        (b"BZh", "bzip2 compressed data"),
        (b"\x7fELF", "ELF program or library"),
        (b"!<arch>\ndebian", "Debian package"),
        (b"\xed\xab\xee\xdb", "RPM package"),
        (b"<?php", "PHP script text"),
        (b"#!", "script text"),
    ];
    if let Some((_, text)) = STARTS.iter().find(|(start, _)| head.starts_with(start)) {
        return text;
    }
    match std::str::from_utf8(head) {
        _ if head.is_empty() => "empty",
        _ if !is_text(head) => "data",
        Ok(t) if t.is_ascii() => "ASCII text",
        Ok(_) => "UTF-8 Unicode text",
        // The end of the bytes may be in the middle of a character.
        Err(e) if e.error_len().is_none() => "UTF-8 Unicode text",
        Err(_) => "Non-UTF-8 text",
    }
}

/// The kind of an archive by its name, as documented.
pub fn archive(name: &str) -> Option<Archive> {
    let name = name.to_ascii_lowercase();
    let ends = |all: &[&str]| all.iter().any(|e| name.ends_with(e));
    if ends(&[".tar.gz", ".tgz"]) {
        Some(Archive::TarGz)
    } else if ends(&[".tar.bz2", ".tbz"]) {
        Some(Archive::TarBz2)
    } else if ends(&[".tar"]) {
        Some(Archive::Tar)
    } else if ends(&[".zip"]) {
        Some(Archive::Zip)
    } else if ends(&[".gz"]) {
        Some(Archive::Gz)
    } else if ends(&[".bz2"]) {
        Some(Archive::Bz2)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_content_tell_the_kind() {
        assert_eq!(mime("Index.PHP", Kind::File), "application/x-php");
        assert_eq!(mime(".htaccess", Kind::File), "text/plain");
        assert_eq!(mime("x", Kind::File), "application/octet-stream");
        assert_eq!(mime("a.txt", Kind::Dir), "httpd/unix-directory");
        assert_eq!(archive("A.TAR.GZ"), Some(Archive::TarGz));
        assert_eq!(archive("a.sql.gz"), Some(Archive::Gz));
        assert_eq!(archive("a.tar.Z"), None);
        assert_eq!(describe("Καλημέρα".as_bytes()), "UTF-8 Unicode text");
        assert_eq!(describe(&"Καλημέρα".as_bytes()[..3]), "UTF-8 Unicode text");
        assert_eq!(describe(b"\xe9t\xe9"), "Non-UTF-8 text");
        assert_eq!(describe(b"a\0b"), "data");
        assert_eq!(describe(b""), "empty");
    }
}
