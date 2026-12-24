//! Operations on the logins of the web disk, which opens a folder of the
//! account like a drive (WebDAV).

use crate::Secret;
use crate::mail::NewPassword;
use serde::{Deserialize, Serialize};

pub const PLAIN_PORT: u16 = 2077;
pub const TLS_PORT: u16 = 2078;
/// Undocumented. A client shows it, and it is a part of every digest, so it can never change.
pub const REALM: &str = "PanelKeel";

/// What TLS 1.2 may use here, by the names that administrators know from other
/// servers. All have forward secrecy. TLS 1.3 has a set of its own, which cannot be chosen.
pub const CIPHERS: &[&str] = &[
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
];

/// What a client that must not send its password makes of it (RFC 7616 with MD5,
/// which is all that old clients know). As good as the password for this service.
pub fn digest(login: &str, password: &str) -> Secret {
    Secret(md5(&format!("{login}:{REALM}:{password}")))
}

pub fn md5(text: &str) -> String {
    use md5::Digest;
    md5::Md5::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// `login` is `name@domain`, or the account's name for its own login.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    List {
        account: String,
    },
    Add {
        account: String,
        login: String,
        password: NewPassword,
        dir: String,
        read_only: bool,
        private: bool,
        digest: bool,
    },
    /// `destroy` refuses if somebody else uses the folder. It does not delete the folder.
    Delete {
        account: String,
        login: String,
        destroy: bool,
    },
    Password {
        account: String,
        login: String,
        password: Secret,
        digest: Option<bool>,
    },
    /// Needs the password to switch it on.
    Digest {
        account: String,
        login: String,
        password: Option<Secret>,
        on: bool,
    },
    Dir {
        account: String,
        login: String,
        dir: String,
        private: Option<bool>,
    },
    Permissions {
        account: String,
        login: String,
        read_only: bool,
    },
    /// For the web server, which knows no settings. Every client can see the same.
    Encryption,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Login {
    pub login: String,
    /// From the home directory. Empty for the home directory itself.
    pub dir: String,
    pub read_only: bool,
    pub private: bool,
    pub digest: bool,
    /// The account's own login, which always exists.
    pub main: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Encryption {
    pub only_newest: bool,
    /// From [`CIPHERS`], in the order of preference.
    pub ciphers: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Logins(Vec<Login>),
    Encryption(Encryption),
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_digest_is_the_published_one() {
        // RFC 7616, 3.9.1.
        assert_eq!(super::md5("Mufasa:http-auth@example.org:Circle of Life"), "3d78807defe7de2157e2b0b6573a855f");
    }
}
