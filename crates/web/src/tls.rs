//! The encryption of the web disk, which the administrator can narrow. The
//! broker keeps the choice, and this program asks for it now and then.

use anyhow::Context;
use axum_server::tls_rustls::RustlsConfig;
use panelkeel_proto::webdisk::{Encryption, Op, Reply};
use panelkeel_proto::{Auth, Broker, Op as AnyOp, Reply as AnyReply, Request, SocketBroker};

use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{ServerConfig, version};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

/// How long a change may take.
const PAUSE: Duration = Duration::from_secs(15);

fn wanted(socket: &str) -> Option<Encryption> {
    let auth = Auth::Nobody { ip: IpAddr::V4(Ipv4Addr::LOCALHOST) };
    match SocketBroker(socket).call(Request { auth, op: AnyOp::WebDisk(Op::Encryption) }) {
        Ok(Ok(AnyReply::WebDisk(Reply::Encryption(e)))) => Some(e),
        // Without the broker nobody can sign in here either.
        _ => None,
    }
}

/// The library's name for `ECDHE-RSA-AES256-GCM-SHA384`.
fn library_name(cipher: &str) -> String {
    let name = cipher.replace("AES", "WITH_AES_").replace("CHACHA20", "WITH_CHACHA20").replace('-', "_");
    let end = if name.ends_with("POLY1305") { "_SHA256" } else { "" };
    format!("TLS_{name}{end}")
}

fn config(wanted: &Encryption, certificate: &str, key: &str) -> anyhow::Result<ServerConfig> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    let all = std::mem::take(&mut provider.cipher_suites);
    let name = |s: &rustls::SupportedCipherSuite| format!("{:?}", s.suite());
    provider.cipher_suites = all.iter().filter(|s| s.tls13().is_some()).copied().collect();
    let chosen = wanted.ciphers.iter().map(|c| library_name(c));
    provider.cipher_suites.extend(chosen.filter_map(|c| all.iter().find(|s| name(s) == c)));
    let versions: &[_] = if wanted.only_newest { &[&version::TLS13] } else { &[&version::TLS13, &version::TLS12] };
    let chain = CertificateDer::pem_file_iter(certificate)?.collect::<Result<_, _>>()?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)?
        .with_no_client_auth()
        .with_single_cert(chain, PrivateKeyDer::from_pem_file(key)?)?;
    // The order is the administrator's.
    config.ignore_client_order = true;
    config.alpn_protocols = vec![b"h2".into(), b"http/1.1".into()];
    Ok(config)
}

pub async fn for_web_disks(socket: String, files: [String; 2], used: crate::Stamp) -> anyhow::Result<RustlsConfig> {
    let first = wanted(&socket);
    // Until the broker answers, nothing is refused that its defaults allow.
    let start = first.clone().unwrap_or_else(|| Encryption {
        only_newest: false,
        ciphers: panelkeel_proto::webdisk::CIPHERS.iter().map(|c| c.to_string()).collect(),
    });
    let now = config(&start, &files[0], &files[1]).context("the encryption of the web disk")?;
    let shared = RustlsConfig::from_config(Arc::new(now));
    let (ours, mut last) = (shared.clone(), (start, used));
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(PAUSE).await;
            let socket = socket.clone();
            let Ok(Some(encryption)) = tokio::task::spawn_blocking(move || wanted(&socket)).await else { continue };
            // A renewed certificate counts as a change too.
            let next = (encryption, crate::stamp(&files));
            if next == last {
                continue;
            }
            match config(&next.0, &files[0], &files[1]) {
                Ok(config) => {
                    ours.reload_from_config(Arc::new(config));
                    panelkeel_log::info!("the web disk uses the new encryption settings or certificate");
                }
                Err(e) => panelkeel_log::error!("the encryption of the web disk stays as it was: {e:#}"),
            }
            last = next;
        }
    });
    Ok(shared)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_cipher_is_known_to_the_library() {
        let all = rustls::crypto::aws_lc_rs::default_provider().cipher_suites;
        for cipher in panelkeel_proto::webdisk::CIPHERS {
            let name = library_name(cipher);
            assert!(all.iter().any(|s| format!("{:?}", s.suite()) == name), "{name}");
        }
    }
}
