//! What PowerDNS needs to exchange zones with other servers: keys and rights in
//! its database, and the copies that it writes. Both belong to its own user, so
//! everything here runs as that user.

use super::keys::{as_server, ready, sql};
use crate::dns::{Zones, partners::Link};
use std::io;

/// `deploy/setup/25-dns-keys.sh` makes it.
const COPIES: &str = "/var/lib/panelkeel-dns/copies";

pub(super) fn file(zone: &str) -> String {
    format!("{COPIES}/{zone}.db")
}

/// The part of the server's list for zones that others have.
pub(super) fn list(links: &[Link]) -> String {
    let mut out = String::new();
    for link in links {
        for zone in &link.copies {
            out += &format!(
                "zone \"{zone}\" {{ type slave; masters {{ {}; }}; file \"{}\"; }};\n",
                link.server,
                file(zone)
            );
        }
    }
    out
}

/// The rows for these partners, each as the statement that writes it.
fn wanted(zones: &Zones, links: &[Link]) -> String {
    // All values are names, numbers and base64 that were checked, so none has a quote in it.
    let mut out: Vec<String> = vec![];
    for link in links {
        let key = &link.key;
        out.push(format!(
            "INSERT INTO tsigkeys(name,algorithm,secret) VALUES('{key}','hmac-sha256','{}');",
            link.secret.0
        ));
        let mut meta = |zone: &str, kind: &str, value: &str| {
            out.push(format!("INSERT INTO domainmetadata(domain,kind,content) VALUES('{zone}','{kind}','{value}');"));
        };
        if let Some((catalog, _)) = &link.catalog {
            for zone in zones.keys().chain([catalog]) {
                meta(zone, "TSIG-ALLOW-AXFR", key);
                meta(zone, "ALSO-NOTIFY", &link.server);
            }
        }
        for zone in &link.copies {
            meta(zone, "AXFR-MASTER-TSIG", key);
        }
    }
    out.sort();
    out.join("\n")
}

const CLEAR: &str = "DELETE FROM tsigkeys WHERE name LIKE 'pk-%';
DELETE FROM domainmetadata WHERE kind IN ('TSIG-ALLOW-AXFR','ALSO-NOTIFY','AXFR-MASTER-TSIG');\n";

/// Gives the partners their rights. Returns the old ones if they were others, for `restore`.
pub(super) fn grant(zones: &Zones, links: &[Link]) -> io::Result<Option<String>> {
    if !ready() {
        return Ok(None);
    }
    let old = sql(
        "SELECT 'INSERT INTO tsigkeys(name,algorithm,secret) VALUES('||quote(name)||','||quote(algorithm)||','||quote(secret)||');' AS row FROM tsigkeys WHERE name LIKE 'pk-%'
UNION ALL SELECT 'INSERT INTO domainmetadata(domain,kind,content) VALUES('||quote(domain)||','||quote(kind)||','||quote(content)||');' FROM domainmetadata WHERE kind IN ('TSIG-ALLOW-AXFR','ALSO-NOTIFY','AXFR-MASTER-TSIG')
ORDER BY row;",
    )?;
    let new = wanted(zones, links);
    if old == new {
        return Ok(None);
    }
    sql(&format!("{CLEAR}{new}"))?;
    Ok(Some(old))
}

pub(super) fn restore(old: &str) -> io::Result<()> {
    sql(&format!("{CLEAR}{old}")).map(|_| ())
}

/// A partner's list of zones as the name server wrote it, and when.
pub fn catalog(name: &str) -> io::Result<Option<(i64, String)>> {
    let path = file(name);
    if !ready() {
        return Ok(None);
    }
    let (found, time, _) = as_server("stat", &["-c", "%Y", "--", &path], "", true)?;
    if !found {
        return Ok(None);
    }
    let (read, text, _) = as_server("cat", &["--", &path], "", true)?;
    if !read || text.len() as u64 >= super::MAX_OUTPUT {
        return Err(io::Error::other("the partner's list of zones is not readable, or too long"));
    }
    Ok(Some((time.parse().map_err(io::Error::other)?, text)))
}

pub fn fetch(name: &str) {
    // If the partner is away, the next minute tries again.
    let _ = super::control(&["retrieve", name]);
}

pub fn forget(zones: &[String]) -> io::Result<()> {
    if zones.is_empty() || !ready() {
        return Ok(());
    }
    super::keys::forget(zones.iter().map(String::as_str))?;
    // In parts, because the arguments of a program have a limit.
    for part in zones.chunks(200) {
        let files: Vec<String> = part.iter().map(|z| file(z)).collect();
        let args: Vec<&str> = ["-f", "--"].into_iter().chain(files.iter().map(String::as_str)).collect();
        if !as_server("rm", &args, "", true)?.0 {
            return Err(io::Error::other("could not delete the files of old copies"));
        }
    }
    Ok(())
}
