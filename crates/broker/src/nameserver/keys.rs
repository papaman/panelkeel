//! Signing keys: `pdnsutil` makes and changes them in a database of PowerDNS.
//!
//! The database belongs to the name server's user, and so does everything
//! that runs here. Root never opens a file in a folder that this user can change.

use super::{SETTINGS, file, finish, list};
use crate::record;
use panelkeel_proto::Secret;
use panelkeel_proto::dns::{Key, KeyKind, NewKey, Nsec3, Signing, SigningChange};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;

/// `deploy/setup/25-dns-keys.sh` makes it, with the database inside.
const DATABASE: &str = "/var/lib/panelkeel-dns/keys.db";
/// Settings for the tools that name one zone only: with the server's own list
/// they would read every zone each time. Root writes it, the name server's user reads it.
const TOOL: &str = "/var/named/.tool";

pub fn ready() -> bool {
    super::installed() && SETTINGS.iter().any(|f| Path::new(&f.replace(".conf", "-keys.conf")).exists())
}

fn not_ready<T>() -> io::Result<T> {
    Err(io::Error::other("the name server is not set up for signing"))
}

/// The user that the name server runs as.
fn user() -> io::Result<(u32, u32)> {
    let found = ["pdns", "powerdns"].iter().find_map(|n| nix::unistd::User::from_name(n).ok().flatten());
    let user = found.ok_or_else(|| io::Error::other("the name server has no user"))?;
    Ok((user.uid.as_raw(), user.gid.as_raw()))
}

/// Runs a program as the name server's user. `input` may be secret, so it is
/// never in the arguments, and `log` says whether the output may be logged.
pub(super) fn as_server(program: &str, args: &[&str], input: &str, log: bool) -> io::Result<(bool, String, String)> {
    let (uid, gid) = user()?;
    let note = record::Command::new(program, args);
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .current_dir("/")
        .uid(uid)
        .gid(gid)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let (stdin, stdout, stderr) = (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let (mut out, mut errors) = (vec![], vec![]);
    // All three at once, because a full pipe would stop the program.
    let read = std::thread::scope(|s| {
        s.spawn(|| stdin.map(|mut p| p.write_all(input.as_bytes())));
        s.spawn(|| stderr.map(|p| p.take(1 << 16).read_to_end(&mut errors)));
        stdout.map_or(Ok(0), |p| p.take(super::MAX_OUTPUT).read_to_end(&mut out))
    });
    let status = child.wait()?;
    let text = |b: &[u8]| String::from_utf8_lossy(b).trim().to_owned();
    let (out, errors) = (text(&out), text(&errors));
    note.tool(status.success(), if log { &errors } else { "" });
    read?;
    Ok((status.success(), out, errors))
}

/// Runs SQL in one transaction. The text may hold keys, so errors do not repeat it.
pub(super) fn sql(statements: &str) -> io::Result<String> {
    let input = format!(".timeout 5000\n.bail on\nBEGIN IMMEDIATE;\n{statements}\nCOMMIT;\n");
    // Without the commands that reach files or programs. sqlite3 before 3.37 has no such switch, and
    // then only the user that it runs as stands in the way.
    static SAFE: OnceLock<bool> = OnceLock::new();
    let safe = *SAFE.get_or_init(|| {
        as_server("sqlite3", &["-batch", "-safe", ":memory:"], "", false).is_ok_and(|(worked, _, _)| worked)
    });
    let args: &[&str] = if safe { &["-batch", "-safe", DATABASE] } else { &["-batch", DATABASE] };
    match as_server("sqlite3", args, &input, false)? {
        (true, out, _) => Ok(out),
        _ => Err(io::Error::other("the name server's key database refused a change")),
    }
}

/// `pdnsutil` for one zone.
fn tool(zone: &str, args: &[&str], log: bool) -> io::Result<(bool, String, String)> {
    let (_, gid) = user()?;
    let write = |name: &str, text: &str| -> io::Result<()> {
        let path = format!("{TOOL}/{name}");
        let _ = fs::remove_file(&path);
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(&path)?;
        std::os::unix::fs::fchown(&f, None, Some(gid))?;
        f.write_all(text.as_bytes())
    };
    if !Path::new(TOOL).is_dir() {
        fs::DirBuilder::new().mode(0o750).create(TOOL)?;
        std::os::unix::fs::chown(TOOL, None, Some(gid))?;
    }
    write("list", &list([zone].into_iter(), file))?;
    write("pdns.conf", &format!("launch=bind\nbind-config={TOOL}/list\nbind-dnssec-db={DATABASE}\n"))?;
    let config = format!("--config-dir={TOOL}");
    let all: Vec<&str> = [config.as_str()].into_iter().chain(args.iter().copied()).collect();
    as_server("pdnsutil", &all, "", log)
}

fn done(args: &[&str], (ok, out, errors): (bool, String, String)) -> io::Result<String> {
    if ok {
        return Ok(out);
    }
    // The rest is about reading the zones.
    let why = errors.lines().rfind(|l| !l.contains("[bindbackend]")).unwrap_or_default();
    Err(io::Error::other(format!("pdnsutil {} failed: {why}", args[0])))
}

/// Runs one change that names the zone second, as nearly all of them do.
fn change_zone(zone: &str, command: &str, more: &[&str]) -> io::Result<String> {
    let args: Vec<&str> = [command, zone].into_iter().chain(more.iter().copied()).collect();
    done(&args, tool(zone, &args, true)?)
}

/// Reads what `pdnsutil show-zone` prints.
fn parse(text: &str) -> Signing {
    let mut out = Signing::default();
    let mut narrow = false;
    for line in text.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        let after = |name: &str| {
            let at = words.iter().position(|w| *w == name)?;
            words.get(at + 2).map(|w| w.trim_end_matches(','))
        };
        let number = |name: &str| after(name).and_then(|w| w.parse::<u32>().ok()).unwrap_or_default();
        match &words[..] {
            ["ID", "=", id, kind, ..] => out.keys.push(Key {
                id: id.parse().unwrap_or_default(),
                kind: kind.trim_matches(['(', ')', ',']).into(),
                flags: number("flags") as u16,
                tag: number("tag") as u16,
                algorithm: number("algo") as u8,
                bits: number("bits") as u16,
                active: words.contains(&"Active"),
                created: 0,
                dnskey: String::new(),
                digests: vec![],
            }),
            [_, "DNSKEY", "=", _, "IN", "DNSKEY", value @ ..] => {
                if let Some(key) = out.keys.last_mut() {
                    key.dnskey = value.iter().take_while(|w| **w != ";").copied().collect::<Vec<_>>().join(" ");
                }
            }
            ["DS", "=", _, "IN", "DS", _, _, kind, digest, ..] => {
                if let (Some(key), Ok(kind)) = (out.keys.last_mut(), kind.parse()) {
                    key.digests.push((kind, (*digest).into()));
                }
            }
            ["NSEC3PARAM", _, opt_out, iterations, salt] => {
                out.nsec3 = Some(Nsec3 {
                    iterations: iterations.parse().unwrap_or_default(),
                    salt: if *salt == "-" { String::new() } else { (*salt).into() },
                    narrow: false,
                    opt_out: *opt_out == "1",
                });
            }
            ["NSEC3NARROW", "1"] => narrow = true,
            _ => {}
        }
    }
    if let Some(n) = &mut out.nsec3 {
        n.narrow = narrow;
    }
    out
}

pub fn signing(zone: &str) -> io::Result<Signing> {
    if !ready() {
        return Ok(Signing::default());
    }
    Ok(parse(&change_zone(zone, "show-zone", &[])?))
}

pub fn narrow() -> io::Result<Vec<String>> {
    if !ready() {
        return Ok(vec![]);
    }
    let zones = sql("SELECT domain FROM domainmetadata WHERE kind='NSEC3NARROW' AND content='1';")?;
    Ok(zones.lines().map(str::to_owned).collect())
}

pub fn private_key(zone: &str, id: u32) -> io::Result<Secret> {
    let id = id.to_string();
    let args = ["export-zone-key", zone, &id];
    done(&args, tool(zone, &args, false)?).map(|k| Secret(k + "\n"))
}

/// The rows of a zone as statements that write them again.
fn saved(zone: &str) -> io::Result<String> {
    sql(&format!(
        "SELECT 'INSERT INTO cryptokeys(id,domain,flags,active,published,content) VALUES('||id||','||quote(domain)||','||flags||','||active||','||published||','||quote(content)||');' FROM cryptokeys WHERE domain='{zone}';
SELECT 'INSERT INTO domainmetadata(domain,kind,content) VALUES('||quote(domain)||','||quote(kind)||','||quote(content)||');' FROM domainmetadata WHERE domain='{zone}';"
    ))
}

fn forgotten(zone: &str) -> String {
    format!("DELETE FROM cryptokeys WHERE domain='{zone}'; DELETE FROM domainmetadata WHERE domain='{zone}';\n")
}

/// Nothing stays of a zone that goes, so that the next owner of the name gets no old key.
pub fn forget<'a>(zones: impl Iterator<Item = &'a str>) -> io::Result<()> {
    let all: String = zones.map(forgotten).collect();
    if all.is_empty() || !ready() {
        return Ok(());
    }
    sql(&all).map(|_| ())
}

/// Changes the keys. `then` publishes the zone; if anything fails, the old keys are back.
pub fn change<T>(
    zone: &str,
    change: &SigningChange,
    then: impl FnOnce() -> io::Result<T>,
) -> io::Result<(Option<u32>, T)> {
    if !ready() {
        return not_ready();
    }
    let old = saved(zone)?;
    let result = apply(zone, change).and_then(|id| {
        let args = ["check-zone", zone];
        let (ok, out, errors) = tool(zone, &args, true)?;
        let all = [out, errors].join("\n");
        if !super::passed(ok, &all) {
            let problem = all.lines().find(|l| l.starts_with("[Error]")).unwrap_or(&all);
            return Err(io::Error::other(format!("the zone would not work: {problem}")));
        }
        Ok((id, then()?))
    });
    if result.is_err() {
        let back = sql(&format!("{}{old}", forgotten(zone))).and_then(|_| finish(zone));
        if let Err(e) = back {
            panelkeel_log::error!("could not give {zone} its old signing keys back: {e}");
        }
    }
    result
}

fn apply(zone: &str, change: &SigningChange) -> io::Result<Option<u32>> {
    let numbered = |command: &str, id: u32| change_zone(zone, command, &[&id.to_string()]).map(|_| None);
    match change {
        SigningChange::Start { keys, nsec3 } => {
            sql(&format!(
                "DELETE FROM cryptokeys WHERE domain='{zone}'; DELETE FROM domainmetadata WHERE domain='{zone}' AND kind LIKE 'NSEC3%';"
            ))?;
            deny(zone, nsec3.as_ref())?;
            let mut first = None;
            for key in keys {
                let id = add(zone, key)?;
                first = first.or(Some(id));
            }
            Ok(first)
        }
        SigningChange::Stop => {
            sql(&format!(
                "DELETE FROM cryptokeys WHERE domain='{zone}'; DELETE FROM domainmetadata WHERE domain='{zone}' AND kind LIKE 'NSEC3%';"
            ))?;
            Ok(None)
        }
        SigningChange::Add(key) => add(zone, key).map(Some),
        SigningChange::Import { kind, key } => import(zone, *kind, key).map(Some),
        SigningChange::Activate { id } => numbered("activate-zone-key", *id),
        SigningChange::Deactivate { id } => numbered("deactivate-zone-key", *id),
        SigningChange::Remove { id } => numbered("remove-zone-key", *id),
        SigningChange::Denial(nsec3) => deny(zone, nsec3.as_ref()).map(|_| None),
    }
}

fn number(answer: &str) -> io::Result<u32> {
    let id = answer.lines().rev().find_map(|l| l.trim().parse().ok());
    id.ok_or_else(|| io::Error::other("pdnsutil did not name the new key"))
}

fn kind(kind: KeyKind) -> &'static str {
    match kind {
        KeyKind::Ksk => "ksk",
        KeyKind::Zsk => "zsk",
    }
}

fn add(zone: &str, key: &NewKey) -> io::Result<u32> {
    let bits = key.bits.map(|b| b.to_string());
    // The caller has checked the number.
    let algorithm = match key.algorithm {
        5 => "rsasha1",
        7 => "rsasha1-nsec3-sha1",
        8 => "rsasha256",
        10 => "rsasha512",
        14 => "ecdsa384",
        _ => "ecdsa256",
    };
    let state = if key.active { "active" } else { "inactive" };
    let args: Vec<&str> = [kind(key.kind)].into_iter().chain(bits.as_deref()).chain([state, algorithm]).collect();
    number(&change_zone(zone, "add-zone-key", &args)?)
}

fn import(zone: &str, which: KeyKind, key: &Secret) -> io::Result<u32> {
    let (uid, gid) = user()?;
    // The tool only reads keys from a file.
    let path = format!("{TOOL}/key");
    let _ = fs::remove_file(&path);
    if !Path::new(TOOL).is_dir() {
        fs::DirBuilder::new().mode(0o750).create(TOOL)?;
        std::os::unix::fs::chown(TOOL, None, Some(gid))?;
    }
    let result = (|| {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        f.write_all(key.0.as_bytes())?;
        f.set_permissions(fs::Permissions::from_mode(0o400))?;
        std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
        let args = ["import-zone-key", zone, &path, "active", kind(which)];
        let (ok, out, _) = tool(zone, &args, false)?;
        // Its complaint could repeat a part of the key.
        if ok { number(&out) } else { Err(io::Error::other("the name server does not accept this key")) }
    })();
    let _ = fs::remove_file(&path);
    result
}

fn deny(zone: &str, nsec3: Option<&Nsec3>) -> io::Result<()> {
    let Some(n) = nsec3 else { return change_zone(zone, "unset-nsec3", &[]).map(|_| ()) };
    let salt = if n.salt.is_empty() { "-" } else { &n.salt };
    let settings = format!("1 {} {} {salt}", n.opt_out as u8, n.iterations);
    let args: Vec<&str> = [settings.as_str()].into_iter().chain(n.narrow.then_some("narrow")).collect();
    change_zone(zone, "set-nsec3", &args).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_tool_prints_is_understood() {
        let s = parse(
            "This is a Master zone\nMetadata items: \n\tNSEC3NARROW\t1\n\tNSEC3PARAM\t1 1 5 ab\nkeys: \n\
             ID = 4 (KSK), flags = 257, tag = 64867, algo = 8, bits = 2048\tInactive\t Published  ( RSASHA256 ) \n\
             KSK DNSKEY = a.example. IN DNSKEY 257 3 8 AwEA+/= ; ( RSASHA256 )\n\
             DS = a.example. IN DS 64867 8 2 265b ; ( SHA256 digest )\n\
             DS = a.example. IN DS 64867 8 4 aba6 ; ( SHA-384 digest )\n\
             ID = 5 (ZSK), flags = 256, tag = 1, algo = 8, bits = 1024\t  Active\t Published  ( RSASHA256 ) \n",
        );
        assert_eq!(s.nsec3, Some(Nsec3 { iterations: 5, salt: "ab".into(), narrow: true, opt_out: true }));
        let k = &s.keys[0];
        assert_eq!((k.id, k.kind.as_str(), k.flags, k.tag, k.algorithm, k.bits), (4, "KSK", 257, 64867, 8, 2048));
        assert_eq!((k.active, k.dnskey.as_str()), (false, "257 3 8 AwEA+/="));
        assert_eq!(k.digests, [(2, "265b".to_owned()), (4, "aba6".to_owned())]);
        assert_eq!((s.keys[1].id, s.keys[1].active, s.keys.len()), (5, true, 2));
        assert_eq!(parse("Metadata items: \n\tNSEC3PARAM\t1 0 0 -\n").nsec3.unwrap().salt, "");
    }
}
