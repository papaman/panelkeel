//! The certificates of the panel's own ports, of mail and of FTP, and who issues
//! certificates. The setup guide uses these.

use crate::Secret;
use crate::ssl::CertificateInfo;
use serde::{Deserialize, Serialize};

/// The address of Let's Encrypt's terms. The page always leads to the current ones.
pub const TERMS: &str = "https://letsencrypt.org/repository/";

/// Services with a certificate of the server, by their documented names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Daemon {
    /// The panel's own ports.
    Panel,
    /// Exim and Dovecot, which share one certificate.
    Mail,
    Ftp,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// The certificates in use, with their private keys.
    Certificates,
    InstallCertificate {
        daemon: Daemon,
        certificate: String,
        key: Secret,
        chain: String,
    },
    /// A new key and a self-signed certificate for the server's name.
    ResetCertificate {
        daemon: Daemon,
    },
    /// Starts automatic certificates from Let's Encrypt. Whoever calls this accepted its terms.
    UseLetsEncrypt,
    StopAutomatic,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Service {
    pub daemon: Daemon,
    pub info: CertificateInfo,
    pub certificate: String,
    pub chain: String,
    pub key: Secret,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    /// What could not follow the change.
    Notes(Vec<String>),
    Services(Vec<Service>),
}
