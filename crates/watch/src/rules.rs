//! Fetches rules for the web application firewall from their provider.
//!
//! A provider publishes a description in YAML. It names an archive for each
//! version of ModSecurity. The broker gets only the texts, and checks them.

use md5::Md5;
use panelkeel_proto::protection::RuleSetAbout;
use panelkeel_proto::watch::RuleSet;
use serde::Deserialize;
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::process::{Command, Stdio};

/// What the panel installs is of this series, and this or newer.
const MODSECURITY: [u32; 3] = [2, 9, 7];
const MOST_ARCHIVE: u64 = 8 << 20;
const MOST_TEXT: u64 = 10 << 20;
const MOST_FILES: usize = 1000;

/// Shows only the first line of what others wrote.
pub fn short(text: &str) -> String {
    text.lines().next().unwrap_or_default().chars().filter(|c| !c.is_control()).take(200).collect()
}

/// Asks curl, which gets everything on standard input.
fn curl(url: &str, options: &str, seconds: u32, most: u64) -> Result<Vec<u8>, String> {
    if !url.starts_with("https://") || url.contains(|c: char| c.is_control() || c == '"' || c == '\\' || c == ' ') {
        return Err("The address must begin with https://.".into());
    }
    let mut child = Command::new("/usr/bin/curl")
        .args(["-q", "--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl does not start: {e}"))?;
    let config = format!(
        "url = \"{url}\"\nproto = \"=https\"\nproto-redir = \"=https\"\nlocation\nmax-redirs = 3\ngloboff\nfail\nsilent\n\
         show-error\nmax-time = {seconds}\nmax-filesize = {most}\nuser-agent = \"PanelKeel\"\n{options}"
    );
    child.stdin.take().map(|mut i| i.write_all(config.as_bytes())).transpose().map_err(|e| e.to_string())?;
    let mut body = vec![];
    if let Some(out) = child.stdout.take() {
        out.take(most + 1).read_to_end(&mut body).map_err(|e| e.to_string())?;
    }
    if body.len() as u64 > most {
        let _ = child.kill();
        let _ = child.wait();
        return Err("The answer is too large.".into());
    }
    let end = child.wait_with_output().map_err(|e| e.to_string())?;
    if !end.status.success() {
        return Err(format!("“{url}” gave no answer: {}", short(&String::from_utf8_lossy(&end.stderr))));
    }
    Ok(body)
}

#[derive(Deserialize)]
struct Attributes {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    vendor_url: String,
    #[serde(default)]
    report_url: String,
}

#[derive(Deserialize)]
struct Archive {
    url: String,
    #[serde(default)]
    distribution: String,
    #[serde(rename = "MD5")]
    md5: String,
    #[serde(rename = "SHA512", default)]
    sha512: String,
}

fn number(version: &str) -> Option<[u32; 3]> {
    let mut parts = version.split('.').map(|p| p.parse().ok());
    let all = [parts.next()??, parts.next()??, parts.next().unwrap_or(Some(0))?];
    parts.next().is_none().then_some(all)
}

/// The name that the address gives the set. It has to be `meta_NAME.yaml`.
fn id(url: &str) -> Option<&str> {
    let file = url.split(['?', '#']).next()?.rsplit('/').next()?;
    let id = file.strip_prefix("meta_")?.strip_suffix(".yaml")?;
    let good = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    (!id.is_empty() && id.len() <= 64 && id.bytes().all(good)).then_some(id)
}

fn describe(url: &str, text: &[u8]) -> Result<RuleSetAbout, String> {
    let id = id(url).ok_or("The address must end with the file name “meta_NAME.yaml”.")?;
    let wrong = |e: serde_yaml_ng::Error| format!("The description is not valid: {}", short(&e.to_string()));
    let mut all: BTreeMap<String, serde_yaml_ng::Value> = serde_yaml_ng::from_slice(text).map_err(wrong)?;
    let attributes = all.remove("attributes").ok_or("The description has no “attributes”.")?;
    let attributes: Attributes = serde_yaml_ng::from_value(attributes).map_err(wrong)?;
    let versions: BTreeMap<[u32; 3], String> = all.keys().filter_map(|k| Some((number(k)?, k.clone()))).collect();
    // Rules for an older version of the same series work, those for a newer one may not.
    let fits = |v: &[u32; 3]| v[0] == MODSECURITY[0] && *v <= MODSECURITY;
    let Some((_, best)) = versions.iter().rfind(|(v, _)| fits(v)) else {
        return Err("It has no rules for this server's version of ModSecurity.".into());
    };
    let archive = all.remove(best).unwrap_or_default();
    let archive: Archive = serde_yaml_ng::from_value(archive).map_err(wrong)?;
    let hex = |text: &str, length: usize| text.len() == length && text.bytes().all(|b| b.is_ascii_hexdigit());
    if !hex(&archive.md5, 32) || !(archive.sha512.is_empty() || hex(&archive.sha512, 128)) {
        return Err("The description has no valid checksum.".into());
    }
    Ok(RuleSetAbout {
        id: id.into(),
        name: attributes.name,
        description: attributes.description,
        homepage: attributes.vendor_url,
        report_url: attributes.report_url,
        url: url.into(),
        archive: archive.url,
        version: archive.distribution,
        md5: archive.md5.to_ascii_lowercase(),
        sha512: archive.sha512.to_ascii_lowercase(),
        supported: versions.into_values().collect(),
    })
}

fn hexed(sum: &[u8]) -> String {
    sum.iter().map(|b| format!("{b:02x}")).collect()
}

/// The rules and the lists that they read. Everything is in one folder with the set's name.
fn unpack(id: &str, archive: Vec<u8>) -> Result<Vec<(String, String)>, String> {
    let broken = |e: &dyn std::fmt::Display| format!("The archive cannot be read: {}", short(&e.to_string()));
    let mut zip = zip::ZipArchive::new(Cursor::new(archive)).map_err(|e| broken(&e))?;
    let (mut files, mut left) = (vec![], MOST_TEXT);
    for n in 0..zip.len() {
        let mut entry = zip.by_index(n).map_err(|e| broken(&e))?;
        let name = entry.name().map_err(|e| broken(&e))?.into_owned();
        let Some(path) = name.strip_prefix(id).and_then(|p| p.strip_prefix('/')) else {
            return Err(format!("The archive must hold everything in the folder “{id}”."));
        };
        if !entry.is_file() || ![".conf", ".data", ".txt"].iter().any(|end| path.ends_with(end)) {
            continue;
        }
        let mut text = vec![];
        (&mut entry).take(left + 1).read_to_end(&mut text).map_err(|e| broken(&e))?;
        left = left.checked_sub(text.len() as u64).ok_or("The rules are too large.")?;
        if files.len() == MOST_FILES {
            return Err("The archive holds too many files.".into());
        }
        let text = String::from_utf8(text).map_err(|_| format!("“{}” is not text in UTF-8.", short(path)))?;
        files.push((path.to_owned(), text.replace("\r\n", "\n")));
    }
    files.sort();
    Ok(files)
}

pub fn fetch(url: &str, rules: bool) -> Result<RuleSet, String> {
    // First, because no address without such a name can work.
    id(url).ok_or("The address must end with the file name “meta_NAME.yaml”.")?;
    let about = describe(url, &curl(url, "", 12, 1 << 18)?)?;
    if !rules {
        return Ok(RuleSet { about, files: vec![] });
    }
    let archive = curl(&about.archive, "", 40, MOST_ARCHIVE)?;
    let good = hexed(&Md5::digest(&archive)) == about.md5
        && (about.sha512.is_empty() || hexed(&Sha512::digest(&archive)) == about.sha512);
    if !good {
        return Err("The archive is damaged: its checksum is not the one in the description.".into());
    }
    let files = unpack(&about.id, archive)?;
    Ok(RuleSet { about, files })
}

pub fn report(url: &str, report: &serde_json::Value) -> Result<(), String> {
    #[derive(Deserialize)]
    struct Said {
        status: i64,
        #[serde(default)]
        error: Option<String>,
    }
    let quoted = report.to_string().replace('\\', "\\\\").replace('"', "\\\"");
    let options = format!("header = \"Content-Type: application/json\"\ndata-raw = \"{quoted}\"\n");
    let answer = curl(url, &options, 20, 1 << 16)?;
    let said: Said = serde_json::from_slice(&answer).map_err(|_| "The provider's answer is not the expected one.")?;
    match said.status {
        1 => Ok(()),
        _ => Err(format!("The provider refused the report: {}", short(&said.error.unwrap_or_default()))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    const URL: &str = "https://rules.example/a/meta_Acme.yaml";
    const TEXT: &str = "attributes:\n  name: Acme rules\n  description: Ours\n  vendor_url: https://rules.example/\n\
        2.9.10:\n  MD5: 0\n  url: x\n2.7.5:\n  MD5: 0\n  url: x\n\
        2.9.3:\n  MD5: 307CB5320441EBD712E5581D12100DC9\n  distribution: Acme-2\n  url: https://rules.example/a.zip\n";

    #[test]
    fn the_newest_rules_that_fit_are_chosen() {
        let about = describe(URL, TEXT.as_bytes()).unwrap();
        assert_eq!((about.id.as_str(), about.version.as_str()), ("Acme", "Acme-2"));
        assert_eq!(about.supported, ["2.7.5", "2.9.3", "2.9.10"]);
        assert_eq!(about.md5, "307cb5320441ebd712e5581d12100dc9");
        for bad in ["https://rules.example/Acme.yaml", "https://rules.example/meta_../x.yaml", "meta_a b.yaml"] {
            assert!(describe(bad, TEXT.as_bytes()).is_err(), "{bad}");
        }
        assert!(describe(URL, TEXT.replace("2.9.3:", "3.0.0:").replace("2.7.5:", "4:").as_bytes()).is_err());
        assert!(describe(URL, b"- a list").is_err());
    }

    #[test]
    fn only_https_is_asked() {
        for bad in ["http://rules.example/", "file:///etc/passwd", "https://a.example/\"\noutput=\"/tmp/x"] {
            assert!(curl(bad, "", 1, 1).unwrap_err().contains("https://"), "{bad}");
        }
    }

    #[test]
    fn an_archive_holds_one_folder() {
        let pack = |names: &[&str]| {
            let mut zip = zip::ZipWriter::new(Cursor::new(vec![]));
            for name in names {
                zip.start_file(*name, SimpleFileOptions::default()).unwrap();
                zip.write_all(b"one\r\ntwo\n").unwrap();
            }
            zip.finish().unwrap().into_inner()
        };
        let files = unpack("Acme", pack(&["Acme/b.conf", "Acme/a/x.data", "Acme/run.lua"])).unwrap();
        let text = "one\ntwo\n".to_owned();
        assert_eq!(files, [("a/x.data".to_owned(), text.clone()), ("b.conf".into(), text)]);
        assert!(unpack("Acme", pack(&["Acme/b.conf", "Other/a.conf"])).is_err());
        assert!(unpack("Acme", b"nothing".to_vec()).is_err());
    }
}
