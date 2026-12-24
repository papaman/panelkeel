//! One piece of work at one destination.

use anyhow::{Context, bail, ensure};
use panelkeel_proto::backup::{Action, Login, Place, Work};
use panelkeel_proto::transfer;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::net::{IpAddr, Ipv6Addr, ToSocketAddrs};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::process::{Command, Stdio};

/// Not one from the PATH, where an administrator may have another build.
const CURL: &str = "/usr/bin/curl";
/// One request can carry this much to such a store.
const LARGEST_OBJECT: u64 = 5 << 30;
/// Left free on this server.
const RESERVE: u64 = 256 << 20;

/// Does the work. Returns the key of an SFTP server if it was not known before.
pub fn carry(work: &Work, file: Option<File>, folder: &Path, private: bool) -> anyhow::Result<Option<String>> {
    let mut one = One { work, folder, fixed: None, key: work.destination.host_key.clone(), region: None };
    if work.untrusted && !private {
        one.fixed = Some(public_address(&work.destination.place)?);
    }
    if let Place::Sftp { .. } = work.destination.place
        && one.key.is_empty()
    {
        one.key = one.scan()?;
    }
    match &work.action {
        Action::Put { path, size } => one.put(path, file.context("there is no file to send")?, *size)?,
        Action::Get { path } => one.get(path, &[], file.context("there is no file to write to")?)?,
        Action::Ask { path, form } => {
            ensure!(matches!(work.destination.place, Place::Panel { .. }), "only another panel has functions");
            let data = form.iter().map(|(name, value)| ("data", format!("{name}={}", form_value(&value.0))));
            one.get(path, &data.collect::<Vec<_>>(), file.context("there is no file to write to")?)?;
        }
        Action::Delete { path, folder } => one.delete(path, *folder)?,
        Action::Validate => one.validate()?,
        Action::Identify => one.key = one.identify()?,
    }
    Ok((one.key != work.destination.host_key).then_some(one.key))
}

/// Customers must not reach this server's own services, or its neighbours, from inside.
fn public_address(place: &Place) -> anyhow::Result<IpAddr> {
    let (Place::Ftp { host, port, .. } | Place::Sftp { host, port, .. }) = place else {
        bail!("this kind of destination is for administrators");
    };
    let found: Vec<IpAddr> =
        (host.as_str(), *port).to_socket_addrs().context("the host has no address")?.map(|a| a.ip()).collect();
    ensure!(!found.is_empty() && found.iter().all(is_public), "the host is not in the public network");
    Ok(found[0])
}

fn is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let shared = a == 100 && (64..128).contains(&b);
            let special = a == 0 || a >= 240 || (a, b, c) == (192, 0, 0) || a == 198 && (b == 18 || b == 19);
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_documentation()
                || shared
                || special)
        }
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => is_public(&v4.into()),
            // Only what is given out for the public network, and none of the ways into IPv4 or tunnels.
            None => {
                let s = v6.segments();
                s[0] & 0xe000 == 0x2000 && s[0] != 0x2002 && !(s[0] == 0x2001 && (s[1] < 0x200 || s[1] == 0xdb8))
            }
        },
    }
}

struct One<'a> {
    work: &'a Work,
    folder: &'a Path,
    /// The only address that may be used.
    fixed: Option<IpAddr>,
    key: String,
    region: Option<String>,
}

/// One value for curl's settings file.
fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out + "\""
}

/// Keeps a path's folders and hides everything that has a meaning in an address.
fn encoded(path: &str) -> String {
    let mut out = String::new();
    for b in path.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// A value of a form. Curl joins them.
fn form_value(text: &str) -> String {
    encoded(text).replace('/', "%2F")
}

fn bracketed(host: &str) -> String {
    if host.parse::<Ipv6Addr>().is_ok() { format!("[{host}]") } else { host.into() }
}

fn joined(folder: &str, path: &str) -> String {
    match folder.trim_end_matches('/') {
        "" if folder.starts_with('/') => format!("/{path}"),
        "" => path.into(),
        f => format!("{f}/{path}"),
    }
}

/// A program's own reason, without its name.
fn why(messages: &[u8]) -> String {
    let text = String::from_utf8_lossy(messages);
    let last = || text.lines().rev().find(|l| !l.trim().is_empty());
    // Curl explains itself for many lines after some errors.
    let line = text.lines().find(|l| l.starts_with("curl: ")).or_else(last).unwrap_or("it gave no reason");
    let line = line.strip_prefix("curl: ").map_or(line, |l| l.split_once(") ").map_or(l, |(_, rest)| rest));
    line.chars().filter(|c| !c.is_control()).take(300).collect()
}

fn program(name: &str) -> Command {
    let mut c = Command::new(name);
    c.env_clear().env("PATH", "/usr/bin:/bin").env("LC_ALL", "C");
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped());
    c
}

impl One<'_> {
    fn place(&self) -> &Place {
        &self.work.destination.place
    }

    fn private_file(&self, name: &str, text: &str) -> anyhow::Result<std::path::PathBuf> {
        let path = self.folder.join(name);
        let _ = fs::remove_file(&path);
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path)?;
        f.write_all(text.as_bytes())?;
        Ok(path)
    }

    /// Asks an SFTP server for its key, once. It is remembered, so another server cannot take its place later.
    fn scan(&self) -> anyhow::Result<String> {
        let Place::Sftp { host, port, .. } = self.place() else { return Ok(String::new()) };
        let mut c = program("/usr/bin/ssh-keyscan");
        c.args(["-T", "20", "-p", &port.to_string(), "--"]);
        c.arg(self.fixed.map_or(host.clone(), |ip| ip.to_string())).stdout(Stdio::piped());
        let out = c.output().context("starting ssh-keyscan")?;
        let text = String::from_utf8_lossy(&out.stdout);
        let keys = text.lines().filter(|l| !l.starts_with('#')).filter_map(|l| l.split_once(' '));
        let mut keys: Vec<&str> = keys.map(|(_, key)| key.trim()).take(10).collect();
        ensure!(!keys.is_empty(), "the SFTP server did not answer");
        keys.sort();
        Ok(keys.join("\n"))
    }

    /// Where a path is at the destination.
    fn address(&self, path: &str) -> String {
        match self.place() {
            Place::Ftp { host, port, path: base, .. } => {
                let path = joined(base, path);
                // Without the escape, the path counts from the folder of the sign-in.
                let path = path.strip_prefix('/').map_or(encoded(&path), |p| format!("%2F{}", encoded(p)));
                format!("ftp://{}:{port}/{path}", bracketed(host))
            }
            Place::Sftp { host, port, path: base, .. } => {
                let path = joined(base, path);
                let start = if path.starts_with('/') { "" } else { "/~/" };
                format!("sftp://{}:{port}{start}{}", bracketed(host), encoded(&path))
            }
            Place::WebDav { host, port, tls, path: base, .. } => {
                let scheme = if *tls { "https" } else { "http" };
                format!("{scheme}://{}:{port}/{}", bracketed(host), encoded(joined(base, path).trim_start_matches('/')))
            }
            Place::S3 { host, bucket, path: base, .. } => {
                let host = match (host, &self.region) {
                    (Some(h), _) => bracketed(h),
                    (None, Some(r)) => format!("s3.{r}.amazonaws.com"),
                    (None, None) => "s3.amazonaws.com".into(),
                };
                let path = encoded(joined(base, path).trim_start_matches('/'));
                format!("https://{host}/{bucket}/{path}")
            }
            // The broker writes the whole address of what it asks for.
            Place::Panel { host, port, .. } => format!("https://{}:{port}/{path}", bracketed(host)),
            Place::Local { .. } | Place::Program { .. } => String::new(),
        }
    }

    /// Settings for one connection. Everything secret is only here.
    fn settings(&self, address: &str, more: &[(&str, String)]) -> anyhow::Result<String> {
        let mut all: Vec<(&str, String)> = vec![
            ("url", address.into()),
            ("connect-timeout", "30".into()),
            ("speed-time", self.work.destination.timeout.to_string()),
            ("speed-limit", "1".into()),
            ("max-time", self.work.limit.to_string()),
        ];
        let (kind, _) = address.split_once("://").unwrap_or_default();
        all.push(("proto", format!("={kind}")));
        let mut flags = vec!["silent", "show-error", "globoff"];
        let login = |user: &str, password: &str| format!("{user}:{password}");
        match self.place() {
            Place::Ftp { user, password, passive, .. } => {
                all.push(("user", login(user, &password.0)));
                // Encrypted wherever the server can do it.
                flags.extend(["ftp-create-dirs", "ssl", "insecure", "ftp-skip-pasv-ip"]);
                if !passive {
                    all.push(("ftp-port", "-".into()));
                }
            }
            Place::Sftp { host, port, user, login: how, .. } => {
                flags.push("ftp-create-dirs");
                let name = if *port == 22 { host.clone() } else { format!("[{host}]:{port}") };
                let known: String = self.key.lines().map(|k| format!("{name} {k}\n")).collect();
                fs::create_dir_all(self.folder.join(".ssh"))?;
                self.private_file(".ssh/known_hosts", &known)?;
                match how {
                    Login::Password(p) => all.push(("user", login(user, &p.0))),
                    Login::Key { key, passphrase, .. } => {
                        let key = key.as_ref().context("the private key is missing")?;
                        let path = self.private_file("key", &format!("{}\n", key.0.trim()))?;
                        all.push(("user", login(user, "")));
                        all.push(("key", path.display().to_string()));
                        all.push(("pass", passphrase.0.clone()));
                    }
                }
            }
            Place::WebDav { user, password, .. } => {
                all.push(("user", login(user, &password.0)));
                flags.push("fail");
            }
            Place::S3 { key_id, secret, .. } => {
                all.push(("user", login(key_id, &secret.0)));
                let region = self.region.as_deref().unwrap_or("us-east-1");
                all.push(("aws-sigv4", format!("aws:amz:{region}:s3")));
                all.push(("header", "x-amz-content-sha256: UNSIGNED-PAYLOAD".into()));
                flags.push("fail");
            }
            Place::Panel { user, login: how, admin, fingerprint, .. } => {
                flags.push("fail");
                match how {
                    Some(transfer::Login::Password(p)) => all.push(("user", login(user, &p.0))),
                    Some(transfer::Login::Token(t)) => {
                        let scheme = if *admin { "whm" } else { "cpanel" };
                        all.push(("header", format!("Authorization: {scheme} {user}:{}", t.0)));
                    }
                    None => {}
                }
                if let Some(key) = fingerprint {
                    // The key takes the place of the authorities. It is compared before anything is sent.
                    flags.push("insecure");
                    all.push(("pinnedpubkey", format!("sha256//{key}")));
                }
            }
            Place::Local { .. } | Place::Program { .. } => bail!("this destination has no address"),
        }
        if let (Some(ip), Place::Ftp { host, port, .. } | Place::Sftp { host, port, .. }) = (self.fixed, self.place())
            && host.parse::<IpAddr>().is_err()
        {
            all.push(("resolve", format!("{host}:{port}:{}", bracketed(&ip.to_string()))));
        }
        all.extend(more.iter().cloned());
        let mut text: String = flags.iter().map(|f| format!("{f}\n")).collect();
        text.extend(all.iter().map(|(name, value)| format!("{name} = {}\n", quoted(value))));
        Ok(text)
    }

    fn curl(&self, address: &str, more: &[(&str, String)]) -> anyhow::Result<Command> {
        let settings = self.settings(address, more)?;
        let mut c = program(CURL);
        // First, or curl would read settings from its home folder.
        c.arg("-q").arg("--config").env("HOME", self.folder);
        if let Place::Panel { .. } = self.place() {
            // The login of another server's administrator never touches a disk.
            let memory = rustix::fs::memfd_create("settings", rustix::fs::MemfdFlags::CLOEXEC)?;
            let mut memory = File::from(memory);
            memory.write_all(settings.as_bytes())?;
            memory.rewind()?;
            if more.iter().any(|(name, _)| *name == "upload-file") {
                // The input is the content, so the settings come by the other way in. Nothing is written there.
                c.arg("/proc/self/fd/1").stdout(memory);
            } else {
                c.arg("-").stdin(memory);
            }
        } else {
            c.arg(self.private_file("curl", &settings).context("writing the settings")?);
        }
        // Certificates that an administrator trusts beside the usual ones.
        if let Some(bundle) = std::env::var_os("CURL_CA_BUNDLE") {
            c.env("CURL_CA_BUNDLE", bundle);
        }
        Ok(c)
    }

    fn run(&self, mut c: Command) -> anyhow::Result<()> {
        let out = c.output().context("starting curl")?;
        ensure!(out.status.success(), "{}", why(&out.stderr));
        Ok(())
    }

    fn put(&mut self, path: &str, file: File, size: u64) -> anyhow::Result<()> {
        if let Place::Program { .. } = self.place() {
            self.enough_space(size)?;
            let copy = self.folder.join("content");
            std::io::copy(&mut &file, &mut File::create(&copy)?)?;
            return self.script("put", &[&copy.display().to_string(), path]);
        }
        let mut more = vec![("upload-file", "-".to_owned())];
        match self.place() {
            Place::S3 { .. } => {
                ensure!(
                    size <= LARGEST_OBJECT,
                    "the archive is larger than 5 GB, which such a store takes only in parts"
                );
                self.find_region()?;
            }
            Place::WebDav { .. } => self.make_folders(path)?,
            Place::Panel { .. } => more.push(("output", "/dev/null".into())),
            _ => {}
        }
        if matches!(self.place(), Place::S3 { .. } | Place::WebDav { .. }) {
            // The size of a pipe is not known, and these servers want one.
            more.push(("header", format!("Content-Length: {size}")));
            more.push(("header", "Transfer-Encoding:".into()));
            more.push(("header", "Expect:".into()));
        }
        let mut c = self.curl(&self.address(path), &more)?;
        c.stdin(file);
        self.run(c)
    }

    /// Each folder above a path. One that exists is no error.
    fn make_folders(&self, path: &str) -> anyhow::Result<()> {
        let Place::WebDav { path: base, .. } = self.place() else { return Ok(()) };
        let whole = joined(base, path);
        let whole = whole.trim_start_matches('/');
        let root = self.address("");
        let root = &root[..root.len() - encoded(joined(base, "").trim_start_matches('/')).len()];
        for (at, _) in whole.match_indices('/') {
            let address = format!("{root}{}/", encoded(&whole[..at]));
            let c = self.curl(&address, &[("request", "MKCOL".into())])?;
            if let Err(e) = self.run(c)
                && !e.to_string().contains("405")
            {
                return Err(e.context("making a folder"));
            }
        }
        Ok(())
    }

    /// The data center of an Amazon bucket. It says so to anybody.
    fn find_region(&mut self) -> anyhow::Result<()> {
        let Place::S3 { host: None, bucket, .. } = self.place() else { return Ok(()) };
        if self.region.is_some() {
            return Ok(());
        }
        let mut c = program(CURL);
        c.args(["-q", "--silent", "--show-error", "--head", "--max-time", "60", "--proto", "=https"]);
        c.arg(format!("https://s3.amazonaws.com/{bucket}")).stdout(Stdio::piped());
        let out = c.output().context("starting curl")?;
        ensure!(out.status.success(), "{}", why(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
        let region = text.lines().find_map(|l| l.strip_prefix("x-amz-bucket-region:")).map(str::trim);
        let sound = |r: &&str| !r.is_empty() && r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        self.region = Some(region.filter(sound).context("there is no such bucket")?.into());
        Ok(())
    }

    fn enough_space(&self, size: u64) -> anyhow::Result<()> {
        let s = rustix::fs::statvfs(self.folder)?;
        ensure!(s.f_bavail * s.f_frsize > size + RESERVE, "this server has too little space");
        Ok(())
    }

    fn get(&mut self, path: &str, more: &[(&str, String)], file: File) -> anyhow::Result<()> {
        if let Place::Program { .. } = self.place() {
            let copy = self.folder.join("content");
            self.script("get", &[path, &copy.display().to_string()])?;
            std::io::copy(&mut File::open(copy)?, &mut &file)?;
            return Ok(());
        }
        self.find_region()?;
        let mut c = self.curl(&self.address(path), more)?;
        c.stdout(Stdio::piped());
        let mut child = c.spawn().context("starting curl")?;
        let mut from = child.stdout.take().context("curl has no output")?;
        // What goes through a pipe takes no space here. The broker watches where it ends.
        let kept = file.metadata()?.is_file();
        let copied = (|| {
            loop {
                if kept {
                    let s = rustix::fs::fstatvfs(&file)?;
                    ensure!(s.f_bavail * s.f_frsize > RESERVE, "this server has too little space");
                }
                if std::io::copy(&mut from.by_ref().take(32 << 20), &mut &file)? == 0 {
                    return Ok(());
                }
            }
        })();
        drop(from);
        let out = child.wait_with_output()?;
        copied?;
        ensure!(out.status.success(), "{}", why(&out.stderr));
        Ok(())
    }

    /// The certificate of another panel, or nothing if a known authority vouches for it.
    fn identify(&self) -> anyhow::Result<String> {
        let Place::Panel { host, port, .. } = self.place() else { bail!("this is not another panel") };
        let mut c = self.curl(&self.address("login/"), &[])?;
        let out = c.output().context("starting curl")?;
        match out.status.code() {
            Some(0) => return Ok(String::new()),
            // Unknown authority, wrong name, or expired. Older versions have a number for the name alone.
            Some(51 | 60) => {}
            _ => bail!("{}", why(&out.stderr)),
        }
        let mut c = program("/usr/bin/timeout");
        c.args(["--kill-after=5", "30", "/usr/bin/openssl", "s_client", "-connect"]);
        c.arg(format!("{}:{port}", bracketed(host)));
        if host.parse::<IpAddr>().is_err() {
            c.args(["-servername", host]);
        }
        let out = c.stdout(Stdio::piped()).output().context("starting openssl")?;
        let text = String::from_utf8_lossy(&out.stdout);
        let (begin, end) = ("-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----");
        let from = text.find(begin).context("the server showed no certificate")?;
        let to = text[from..].find(end).context("the server showed no certificate")?;
        Ok(text[from..from + to + end.len()].to_owned() + "\n")
    }

    fn delete(&mut self, path: &str, folder: bool) -> anyhow::Result<()> {
        self.find_region()?;
        let whole = |base: &str| joined(base, path);
        let c = match self.place() {
            Place::Program { .. } => {
                let command = if folder { "rmdir" } else { "delete" };
                return self.script(command, &[path]);
            }
            // Such a store has no folders.
            Place::S3 { .. } if folder => return Ok(()),
            Place::S3 { .. } | Place::WebDav { .. } => {
                let end = if folder { "/" } else { "" };
                self.curl(&format!("{}{end}", self.address(path)), &[("request", "DELETE".into())])?
            }
            Place::Ftp { path: base, .. } => {
                let command = format!("{} {}", if folder { "RMD" } else { "DELE" }, whole(base));
                // Curl insists on a transfer, so it also asks for the names in a folder.
                self.curl(&self.address_of_start(), &[("quote", command), ("request", "NLST".into())])?
            }
            Place::Sftp { path: base, .. } => {
                let name = whole(base).replace('\\', "\\\\").replace('"', "\\\"");
                let command = format!("{} \"{name}\"", if folder { "rmdir" } else { "rm" });
                self.curl(&self.address_of_start(), &[("quote", command)])?
            }
            Place::Local { .. } | Place::Panel { .. } => bail!("this program does not do that"),
        };
        match self.run(c) {
            // Somebody else deleted it.
            Err(e) if ["550", "404", "No such file"].iter().any(|t| e.to_string().contains(t)) => Ok(()),
            other => other,
        }
    }

    fn address_of_start(&self) -> String {
        let (Place::Ftp { host, port, .. } | Place::Sftp { host, port, .. }) = self.place() else {
            return String::new();
        };
        match self.place() {
            Place::Ftp { .. } => format!("ftp://{}:{port}/", bracketed(host)),
            _ => format!("sftp://{}:{port}/~/", bracketed(host)),
        }
    }

    /// The administrator's own program, with the published arguments: the command, the working
    /// folder at the destination, the command's own ones, then the host and the user if there are any.
    fn script(&self, command: &str, args: &[&str]) -> anyhow::Result<()> {
        let Place::Program { script, host, user, password, path } = self.place() else { bail!("there is no program") };
        let mut c = program("/usr/bin/timeout");
        c.arg("--kill-after=5").arg(self.work.limit.to_string()).arg(script).arg(command);
        c.arg(if path.is_empty() { "/" } else { path }).args(args);
        c.args([host, user].into_iter().filter(|t| !t.is_empty()));
        c.env("PASSWORD", &password.0).env("HOME", self.folder).current_dir(self.folder);
        let out = c.output().context("starting the program")?;
        ensure!(out.status.success(), "the program failed: {}", why(&out.stderr));
        Ok(())
    }

    /// Sends, reads and deletes a small file.
    fn validate(&mut self) -> anyhow::Result<()> {
        let content = format!("A test of the backup destination, number {}.\n", self.work.id);
        let name = format!("panelkeel-test-{}", self.work.id);
        let path = self.private_file("test", &content)?;
        self.put(&name, File::open(&path)?, content.len() as u64).context("sending a file")?;
        let back = self.folder.join("back");
        let mut file = OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(back)?;
        self.get(&name, &[], file.try_clone()?).context("reading the file again")?;
        let mut text = String::new();
        file.rewind()?;
        file.take(1 << 16).read_to_string(&mut text)?;
        ensure!(text == content, "the file came back changed");
        self.delete(&name, false).context("deleting the file")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_public_addresses() {
        for bad in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fd00::1",
            "::ffff:127.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "2001::1",
            "2001:db8::1",
            "198.18.0.1",
        ] {
            assert!(!is_public(&bad.parse().unwrap()), "{bad}");
        }
        for good in ["8.8.8.8", "2606:4700::1111", "1.1.1.1", "2001:4860:4860::8888"] {
            assert!(is_public(&good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn texts_cannot_become_settings() {
        assert_eq!(quoted("a\"b\\c\nurl = x"), "\"a\\\"b\\\\c url = x\"");
        assert_eq!(encoded("/a b/ü?#%.tar"), "/a%20b/%C3%BC%3F%23%25.tar");
        assert_eq!(joined("/", "x"), "/x");
        assert_eq!(joined("", "x"), "x");
        assert_eq!(joined("a/b/", "x"), "a/b/x");
        assert_eq!(why(b"curl: (67) Access denied: 530\n"), "Access denied: 530");
    }
}
