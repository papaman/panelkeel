//! The certificates of the panel's own ports, of mail and of FTP, and who issues
//! certificates.
//!
//! The installation prepares all of this. These operations change it later,
//! mostly from the setup guide, and only full administrators may use them.

use crate::certificates::{self, PrivateKey, covers, key_id};
use crate::server::machine::output;
use crate::ssl::{Check, LEASE};
use crate::{Caller, FakeSystem, Inner, internal, now, reject, sites, system, validate};
use panelkeel_places::here;
use panelkeel_proto::ssl::{CertificateInfo, KeyKind, Problem, Subject, Work};
use panelkeel_proto::{Failure, Secret, setup::*};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::Path;
use std::time::Duration;

/// Who owns the server's work at the program that requests certificates. No account can have this name.
pub(crate) const OWNER: &str = "root";
const DAEMONS: [Daemon; 3] = [Daemon::Panel, Daemon::Mail, Daemon::Ftp];

/// Certificates and key in one file, so that they are always replaced together.
pub(crate) const PANEL_FILE: &str = "/etc/panelkeel/tls/panel.pem";
const MAIL: &str = "/etc/panelkeel-mail";
/// Key first, as the installation writes it.
const FTP_FILE: &str = "/etc/panelkeel/ftp.pem";
const AUTHORITY: &str = "/etc/panelkeel/autossl.env";
const LETS_ENCRYPT: &str = "PANELKEEL_ACME_DIRECTORY=https://acme-v02.api.letsencrypt.org/directory\n\
PANELKEEL_ACME_TERMS=accepted\nPANELKEEL_ACME_CONTACT=\n";

/// This part of the state file. New fields need a default, so that older files still load.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// The certificate that came from the authority. Another one was installed by hand and is left alone.
    automatic: Option<String>,
    check: Check,
}

/// Certificates in PEM form, the server's own first, and the key.
type Pair = (String, String);

/// What this part does to the operating system.
pub trait System {
    /// None: this service is not set up here.
    fn service_certificate(&self, daemon: Daemon) -> io::Result<Option<Pair>>;
    /// Tries the pair first, and keeps the old one if the service does not take it.
    fn install_service_certificate(&mut self, daemon: Daemon, pair: &Pair) -> io::Result<()>;
    /// Starts or stops the program that requests certificates. `false`: something has to start it by hand.
    fn use_authority(&mut self, on: bool) -> io::Result<bool>;
    /// Lets the web server answer for names that belong to no website.
    fn prepare_web_server(&mut self) -> io::Result<()>;
}

/// Replaces a file at once and keeps its owner and mode.
fn rewrite(path: &Path, text: &str) -> io::Result<()> {
    let old = fs::symlink_metadata(path)?;
    if !old.is_file() {
        return Err(io::Error::other(format!("{} is not a file", path.display())));
    }
    replace(path, text, old.mode() & 0o777, old.uid(), old.gid())
}

fn replace(path: &Path, text: &str, mode: u32, uid: u32, gid: u32) -> io::Result<()> {
    let mut new = path.as_os_str().to_owned();
    new.push(".new");
    let _ = fs::remove_file(&new);
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    f.write_all(text.as_bytes())?;
    fchown(&f, Some(uid), Some(gid))?;
    f.set_permissions(fs::Permissions::from_mode(mode))?;
    f.sync_all()?;
    fs::rename(&new, path)
}

/// Several files that change together, with what they were before.
#[derive(Default)]
struct Files(Vec<(String, String)>);

impl Files {
    /// Leaves a missing file alone: its service is not set up.
    fn change(&mut self, path: &str, new: impl FnOnce(&str) -> String) -> io::Result<()> {
        let old = match fs::read_to_string(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            text => text?,
        };
        let new = new(&old);
        if new != old {
            rewrite(Path::new(path), &new)?;
            self.0.push((path.into(), old));
        }
        Ok(())
    }

    fn undo(self) {
        for (path, old) in self.0.into_iter().rev() {
            if let Err(e) = rewrite(Path::new(&path), &old) {
                panelkeel_log::error!("could not restore {path}: {e}");
            }
        }
    }
}

fn with_systemd() -> bool {
    Path::new("/run/systemd/system").exists()
}

fn reload_mail(service: &str) -> io::Result<()> {
    let pid = if service == here().exim_service { here().exim_pid } else { "/run/dovecot/master.pid" };
    sites::reload(service, pid, rustix::process::Signal::HUP)
}

/// The FTP server reads its certificate only when it starts. One that somebody stopped stays stopped.
fn restart_ftp() -> io::Result<()> {
    const SERVICE: &str = "panelkeel-ftp";
    if !with_systemd() {
        return Err(io::Error::other("there is no systemd to restart the FTP server"));
    }
    if system::run("systemctl", ["is-active", "--quiet", SERVICE], None).is_err() {
        return Ok(());
    }
    system::run("systemctl", ["restart", SERVICE], None)?;
    // systemd counts it as started before it has read the file, and starts one that failed again and again.
    std::thread::sleep(Duration::from_millis(500));
    let (_, state) = output("systemctl", &["show", "--property=ActiveState,NRestarts", SERVICE])?;
    if ["ActiveState=active", "NRestarts=0"].iter().all(|wanted| state.lines().any(|l| l == *wanted)) {
        return Ok(());
    }
    Err(io::Error::other("the FTP server does not start with this certificate"))
}

impl System for system::Linux {
    fn service_certificate(&self, daemon: Daemon) -> io::Result<Option<Pair>> {
        let text = match daemon {
            Daemon::Panel => fs::read_to_string(PANEL_FILE),
            Daemon::Ftp => fs::read_to_string(FTP_FILE),
            Daemon::Mail => fs::read_to_string(format!("{MAIL}/tls.crt"))
                .and_then(|c| Ok(c + &fs::read_to_string(format!("{MAIL}/tls.key"))?)),
        };
        let text = match text {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            text => text?,
        };
        let blocks = pem::parse_many(&text).map_err(io::Error::other)?;
        let (certificates, keys): (Vec<_>, Vec<_>) = blocks.iter().partition(|p| p.tag() == "CERTIFICATE");
        let write = |some: Vec<&pem::Pem>| some.into_iter().map(pem::encode).collect::<String>().replace("\r\n", "\n");
        Ok(Some((write(certificates), write(keys))))
    }

    fn install_service_certificate(&mut self, daemon: Daemon, (certificates, key): &Pair) -> io::Result<()> {
        sites::try_pair(certificates, key)?;
        if daemon == Daemon::Panel {
            // The web service notices the new file by itself. The folder has its group.
            let gid = fs::metadata(Path::new(PANEL_FILE).parent().unwrap_or(Path::new("/")))?.gid();
            return replace(Path::new(PANEL_FILE), &format!("{certificates}{key}"), 0o640, 0, gid);
        }
        let mut files = Files::default();
        if daemon == Daemon::Ftp {
            files.change(FTP_FILE, |_| format!("{key}{certificates}"))?;
            return restart_ftp().inspect_err(|_| {
                files.undo();
                let _ = restart_ftp();
            });
        }
        let mut change = || -> io::Result<()> {
            files.change(&format!("{MAIL}/tls.key"), |_| key.clone())?;
            files.change(&format!("{MAIL}/tls.crt"), |_| certificates.clone())?;
            // Exim reads both for every connection.
            system::run("doveconf", ["-n"], None)?;
            reload_mail("dovecot")
        };
        let result = change();
        if result.is_err() {
            files.undo();
            let _ = reload_mail("dovecot");
        }
        result
    }

    fn use_authority(&mut self, on: bool) -> io::Result<bool> {
        const SERVICE: &str = "panelkeel-autossl";
        if on {
            if fs::read_to_string(AUTHORITY).ok().as_deref() != Some(LETS_ENCRYPT) {
                replace(Path::new(AUTHORITY), LETS_ENCRYPT, 0o644, 0, 0)?;
            }
        } else {
            match fs::remove_file(AUTHORITY) {
                Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
                _ => {}
            }
        }
        if !with_systemd() {
            return Ok(false);
        }
        // It does not start without the file, and asks this broker for work once this operation has ended.
        system::run("systemctl", [if on { "restart" } else { "stop" }, SERVICE], None)?;
        Ok(true)
    }

    fn prepare_web_server(&mut self) -> io::Result<()> {
        sites::prepare()
    }
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    pub certificates: Vec<(Daemon, Pair)>,
    pub authority: Option<bool>,
    pub fail: bool,
}

impl System for FakeSystem {
    fn service_certificate(&self, daemon: Daemon) -> io::Result<Option<Pair>> {
        Ok(self.setup.certificates.iter().find(|(d, _)| *d == daemon).map(|(_, p)| p.clone()))
    }
    fn install_service_certificate(&mut self, daemon: Daemon, pair: &Pair) -> io::Result<()> {
        if self.setup.fail {
            return Err(io::Error::other("told to fail"));
        }
        self.setup.certificates.retain(|(d, _)| *d != daemon);
        self.setup.certificates.push((daemon, pair.clone()));
        Ok(())
    }
    fn use_authority(&mut self, on: bool) -> io::Result<bool> {
        self.setup.authority = Some(on);
        Ok(true)
    }
    fn prepare_web_server(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The certificates as they come from a file: what the first one says, itself, and the rest.
fn read(text: &str) -> Result<(CertificateInfo, String, String), String> {
    let mut all = certificates::split(text)?;
    if all.is_empty() {
        return Err("There is no certificate in the text.".into());
    }
    let leaf = all.remove(0);
    let mut info = certificates::describe_any(&leaf)?;
    info.user = OWNER.into();
    info.installed = true;
    Ok((info, certificates::join(&[leaf]), certificates::join(&all)))
}

impl<S: system::System> Inner<S> {
    fn service(&self, daemon: Daemon) -> Option<Service> {
        let (text, key) = self
            .system
            .service_certificate(daemon)
            .inspect_err(|e| panelkeel_log::error!("could not read the certificate of {daemon:?}: {e}"))
            .ok()??;
        let read = read(&text).inspect_err(|e| panelkeel_log::error!("the certificate of {daemon:?}: {e}"));
        let (mut info, certificate, chain) = read.ok()?;
        info.automatic = self.store.state.setup.automatic.as_ref() == Some(&info.id);
        Some(Service { daemon, info, certificate, chain, key: Secret(key) })
    }

    /// Checks a certificate and gives it to these services. Returns what it says.
    fn install_service(
        &mut self,
        daemons: &[Daemon],
        text: &str,
        key: &PrivateKey,
        chain: &str,
    ) -> Result<CertificateInfo, Failure> {
        let mut given = certificates::split(text).map_err(Failure::Rejected)?;
        if given.is_empty() {
            return reject("There is no certificate in the text.");
        }
        let leaf = given.remove(0);
        given.extend(certificates::split(chain).map_err(Failure::Rejected)?);
        certificates::usable(&leaf, now()).map_err(Failure::Rejected)?;
        let info = certificates::describe(&leaf).map_err(Failure::Rejected)?;
        if key_id(&info.key) != key_id(&key.public) {
            return reject("The private key does not belong to the certificate.");
        }
        let chain = certificates::chain(&leaf, &given, now()).map_err(Failure::Rejected)?;
        let pair = (certificates::join(&[leaf]) + &certificates::join(&chain), key.text.clone());
        for daemon in daemons {
            self.system
                .install_service_certificate(*daemon, &pair)
                .map_err(internal("install the certificate of the server"))?;
        }
        Ok(info)
    }

    /// A certificate that nobody vouches for.
    fn install_own(&mut self, daemon: Daemon, name: String) -> Result<(), Failure> {
        let key = certificates::generate_key(self.key_type(None)).map_err(Failure::Rejected)?;
        let subject = Subject { domains: vec![name], ..Subject::default() };
        let own = certificates::self_signed(&subject, &key).map_err(Failure::Rejected)?;
        self.install_service(&[daemon], &certificates::join(&[own]), &key, "").map(drop)
    }

    /// Another server is about to send its mail here, and compares the name in the certificate.
    pub(crate) fn certify_mail_server(&mut self, name: &str) -> Result<(), Failure> {
        match self.service(Daemon::Mail) {
            None => Ok(()),
            Some(s) if s.info.domains.iter().any(|d| covers(d, name)) => Ok(()),
            // From the setup, when the server had another name. Mail programs warn about it anyway.
            Some(s) if s.info.self_signed => self.install_own(Daemon::Mail, name.into()),
            Some(_) => reject(format!(
                "The certificate of the mail server there is not for “{name}”. Install one for this name first."
            )),
        }
    }

    /// The services that an automatic certificate replaces: those whose own one is
    /// not worth keeping. One that somebody installed stays until it expires.
    fn replaceable_services(&self) -> Vec<Daemon> {
        let poor = |s: &Service| s.info.self_signed || s.info.automatic || s.info.not_after <= now();
        DAEMONS.into_iter().filter(|d| self.service(*d).is_some_and(|s| poor(&s))).collect()
    }

    /// The server's name, if it needs a certificate now.
    fn wanted_for_server(&self) -> Option<String> {
        let name = validate::domain(&self.system.hostname()).ok()?;
        let good = |s: &Service| {
            let left = s.info.not_after - now();
            !s.info.self_signed
                && s.info.domains.iter().any(|d| covers(d, &name))
                && left >= (s.info.not_after - s.info.not_before) / 3
        };
        let all = self.replaceable_services();
        all.into_iter().any(|d| !self.service(d).is_some_and(|s| good(&s))).then_some(name)
    }

    fn save_setup(&mut self, change: impl FnOnce(&mut State)) -> Result<(), Failure> {
        self.save(|s| change(&mut s.setup)).map(|_| ())
    }
}

/// The server's own name goes first, because the panel itself is of no use to
/// anybody who does not trust it.
pub(crate) fn next_work<S: system::System>(p: &mut Inner<S>) -> Result<Option<Work>, Failure> {
    let check = &p.store.state.setup.check;
    if !check.requested && check.next > now() {
        return Ok(None);
    }
    let Some(name) = p.wanted_for_server() else {
        if p.store.state.setup.check.requested {
            p.save_setup(|s| s.check.requested = false)?;
        }
        return Ok(None);
    };
    if let Err(e) = p.system.prepare_web_server() {
        // The authority will say what is missing.
        panelkeel_log::error!("the web server does not answer for the server's own name: {e}");
    }
    p.save_setup(|s| {
        (s.check.requested, s.check.next) = (false, now() + LEASE);
        s.check.granted = vec![name.clone()];
    })?;
    Ok(Some(Work { user: OWNER.into(), site: name.clone(), names: vec![name], covered: vec![] }))
}

pub(crate) fn request<S: system::System>(p: &mut Inner<S>, names: Vec<String>) -> Result<String, Failure> {
    if names.is_empty() || names != p.store.state.setup.check.granted {
        return reject("The server needs no certificate for these names.");
    }
    let key = certificates::generate_key(KeyKind::Rsa2048).map_err(Failure::Rejected)?;
    let subject = Subject { domains: names.clone(), ..Subject::default() };
    let request = certificates::request(&subject, &key).map_err(Failure::Rejected)?;
    let id = key_id(&key.public);
    drop_pending(p)?;
    p.system.store_key(OWNER, &id, &key.text).map_err(internal("store the private key"))?;
    p.save_setup(|s| s.check.pending = Some((id, names)))?;
    Ok(certificates::request_text(&request))
}

fn drop_pending<S: system::System>(p: &mut Inner<S>) -> Result<(), Failure> {
    if let Some((id, _)) = p.store.state.setup.check.pending.clone() {
        p.save_setup(|s| s.check.pending = None)?;
        p.remove_keys(OWNER, &[id]);
    }
    Ok(())
}

/// Installs what the authority issued, or keeps its reasons.
pub(crate) fn finished<S: system::System>(
    p: &mut Inner<S>,
    certificate: Option<String>,
    problems: Vec<Problem>,
) -> Result<(), Failure> {
    let result = certificate.map(|text| {
        let Some((id, names)) = p.store.state.setup.check.pending.clone() else {
            return reject("There is no request for the server.");
        };
        let (info, ..) = read(&text).map_err(Failure::Rejected)?;
        if info.self_signed || info.domains.is_empty() || info.domains.iter().any(|d| !names.contains(d)) {
            return reject("The certificate is not the one that was requested.");
        }
        let key = p.system.read_key(OWNER, &id).map_err(internal("read the private key"))?;
        let key = certificates::read_key(&key).map_err(Failure::Rejected)?;
        // First, so that a certificate that reached only one service counts as ours.
        let before = p.store.state.setup.automatic.clone();
        let daemons = p.replaceable_services();
        p.save_setup(|s| s.automatic = Some(info.id))?;
        let installed = p.install_service(&daemons, &text, &key, "");
        if installed.is_err() && !DAEMONS.iter().any(|d| p.service(*d).is_some_and(|s| s.info.automatic)) {
            p.save_setup(|s| s.automatic = before)?;
        }
        installed.map(|_| ())
    });
    drop_pending(p)?;
    let site = p.system.hostname();
    p.save_setup(|s| s.check.finish(&site, result.as_ref(), problems))?;
    result.unwrap_or(Ok(()))
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    // The public chart names no privilege for most of these. They decide about
    // the whole server, so only full administrators may use them.
    caller.need("all")?;
    match op {
        Op::Certificates => Ok(Reply::Services(DAEMONS.into_iter().filter_map(|d| p.service(d)).collect())),
        Op::InstallCertificate { daemon, certificate, key, chain } => {
            if p.service(daemon).is_none() {
                return reject("This service is not set up on the server.");
            }
            let key = certificates::read_key(&key.0).map_err(Failure::Rejected)?;
            p.install_service(&[daemon], &certificate, &key, &chain)?;
            Ok(Reply::Services(p.service(daemon).into_iter().collect()))
        }
        Op::ResetCertificate { daemon } => {
            if p.service(daemon).is_none() {
                return reject("This service is not set up on the server.");
            }
            p.install_own(daemon, p.system.hostname())?;
            Ok(Reply::Services(p.service(daemon).into_iter().collect()))
        }
        Op::UseLetsEncrypt => {
            let started = p.system.use_authority(true).map_err(internal("start automatic certificates"))?;
            p.save_setup(|s| s.check.requested = true)?;
            let note = "They are chosen, but this server has no systemd to start panelkeel-autossl.";
            Ok(Reply::Notes(if started { vec![] } else { vec![note.into()] }))
        }
        Op::StopAutomatic => {
            p.system.use_authority(false).map_err(internal("stop automatic certificates"))?;
            p.autossl = None;
            Ok(Reply::Done)
        }
    }
}

/// The server has a new name, so it needs another certificate. Tells whether
/// the present ones already count for it.
pub(crate) fn renamed<S: system::System>(p: &mut Inner<S>, name: &str) -> Result<bool, Failure> {
    p.save_setup(|s| s.check = Check { requested: true, ..Check::default() })?;
    let mut all = DAEMONS.into_iter().filter_map(|d| p.service(d)).peekable();
    Ok(all.peek().is_some() && all.all(|s| s.info.domains.iter().any(|d| covers(d, name))))
}

/// The problems that the authority found with the server's own name.
pub(crate) fn problems(state: &crate::store::State) -> &[panelkeel_proto::ssl::DatedProblem] {
    &state.setup.check.problems
}

/// Asks for the server's certificate at the next opportunity, without waiting after a failure.
pub(crate) fn ask_again(state: &mut crate::store::State) {
    state.setup.check.requested = true;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificates::tests::Authority;
    use crate::{Panel, store::Store};
    use panelkeel_proto::ssl::{AgentOp, Op as Ssl, Reply as SslReply};
    use panelkeel_proto::{Auth, Op as Any, Outcome, Reply as AnyReply, Request};

    fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let p = Panel::new(store, FakeSystem::default());
        let key = certificates::generate_key(KeyKind::P256).unwrap();
        let subject = Subject { domains: vec!["server".into()], ..Subject::default() };
        let own = certificates::join(&[certificates::self_signed(&subject, &key).unwrap()]);
        p.with_system(|s| {
            s.server.name("server");
            s.setup.certificates = DAEMONS.map(|d| (d, (own.clone(), key.text.clone()))).to_vec();
        });
        (p, dir)
    }

    fn root(p: &Panel<FakeSystem>, op: Op) -> Result<Reply, Failure> {
        match p.handle(Request { auth: Auth::LocalRoot, op: Any::Setup(op) }, true)? {
            AnyReply::Setup(r) => Ok(r),
            other => panic!("{other:?}"),
        }
    }

    fn agent(p: &Panel<FakeSystem>, op: AgentOp) -> Outcome {
        p.handle_agent(Request { auth: Auth::AutoSsl, op: Any::Ssl(Ssl::Agent(op)) })
    }

    fn work(p: &Panel<FakeSystem>) -> Option<Work> {
        match agent(p, AgentOp::NextWork).unwrap() {
            AnyReply::Ssl(SslReply::Work(w)) => w,
            other => panic!("{other:?}"),
        }
    }

    fn services(p: &Panel<FakeSystem>) -> Vec<Service> {
        match root(p, Op::Certificates).unwrap() {
            Reply::Services(all) => all,
            other => panic!("{other:?}"),
        }
    }

    fn name(p: &Panel<FakeSystem>, name: &str) -> Outcome {
        let op = Any::Server(panelkeel_proto::server::Op::SetHostname { name: name.into() });
        p.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    /// Lets the test act as the authority: signs for the key that the broker made.
    fn issue(p: &Panel<FakeSystem>, ca: &Authority, host: &str, days: i64) -> String {
        let ask = AgentOp::CreateRequest { user: OWNER.into(), site: host.into(), names: vec![host.into()] };
        agent(p, ask).unwrap();
        let inner = p.lock();
        let (id, _) = inner.store.state.setup.check.pending.clone().unwrap();
        let key = certificates::read_key(&inner.system.ssl.keys[&(OWNER.to_owned(), id)]).unwrap();
        certificates::join(&[ca.issue(&[host], &key, days)])
    }

    fn finish(p: &Panel<FakeSystem>, certificate: Option<String>, problems: Vec<Problem>) -> Outcome {
        agent(p, AgentOp::Finished { user: OWNER.into(), site: "host.example.com".into(), certificate, problems })
    }

    #[test]
    fn the_servers_name_gets_a_certificate_and_keeps_it_current() {
        let (p, _dir) = panel();
        name(&p, "Host.Example.com").unwrap();
        let expected = Work {
            user: OWNER.into(),
            site: "host.example.com".into(),
            names: vec!["host.example.com".into()],
            covered: vec![],
        };
        assert_eq!(work(&p), Some(expected));
        assert_eq!(work(&p), None, "somebody works on it already");
        let ca = Authority::new("Test", None);
        let text = issue(&p, &ca, "host.example.com", 90);
        finish(&p, Some(text), vec![]).unwrap();
        for s in services(&p) {
            assert!(s.info.automatic && !s.info.self_signed, "{:?}", s.daemon);
            assert_eq!(s.info.domains, ["host.example.com"]);
        }
        assert!(p.lock().system.ssl.keys.is_empty(), "the key is only with the services");
        assert_eq!(work(&p), None);
        // A new name needs a new one.
        name(&p, "other.example.com").unwrap();
        assert_eq!(work(&p).unwrap().site, "other.example.com");
    }

    #[test]
    fn a_certificate_that_somebody_installed_stays() {
        let (p, _dir) = panel();
        name(&p, "host.example.com").unwrap();
        let ca = Authority::new("Test", None);
        let key = certificates::generate_key(KeyKind::P256).unwrap();
        let certificate = certificates::join(&[ca.issue(&["host.example.com"], &key, 5)]);
        let install = |daemon, key: &str| {
            let (certificate, chain) = (certificate.clone(), String::new());
            root(&p, Op::InstallCertificate { daemon, certificate, key: Secret(key.into()), chain })
        };
        let wrong = certificates::generate_key(KeyKind::P256).unwrap();
        assert!(install(Daemon::Panel, &wrong.text).is_err());
        install(Daemon::Panel, &key.text).unwrap();
        // Mail still needs one, and only mail gets it.
        assert!(work(&p).is_some());
        let text = issue(&p, &ca, "host.example.com", 90);
        finish(&p, Some(text), vec![]).unwrap();
        let automatic: Vec<_> = services(&p).into_iter().map(|s| (s.daemon, s.info.automatic)).collect();
        assert_eq!(automatic, [(Daemon::Panel, false), (Daemon::Mail, true), (Daemon::Ftp, true)]);
        assert_eq!(work(&p), None);
    }

    #[test]
    fn failures_wait_and_are_reported() {
        let (p, _dir) = panel();
        name(&p, "host.example.com").unwrap();
        work(&p).unwrap();
        let problem = Problem { domain: "host.example.com".into(), text: "no address\nin DNS".into() };
        finish(&p, None, vec![problem]).unwrap();
        assert_eq!(work(&p), None, "it waits");
        let op = Any::Ssl(Ssl::AutoProblems { user: None, domain: Some("host.example.com".into()) });
        let Ok(AnyReply::Ssl(SslReply::Problems(all))) = p.handle(Request { auth: Auth::LocalRoot, op }, true) else {
            panic!()
        };
        assert_eq!(all[0].text, "no addressin DNS");
        // Choosing the authority again means: try now.
        root(&p, Op::UseLetsEncrypt).unwrap();
        assert!(work(&p).is_some());
        // Not what was asked for.
        let ca = Authority::new("Test", None);
        let key = certificates::generate_key(KeyKind::P256).unwrap();
        issue(&p, &ca, "host.example.com", 90);
        let other = certificates::join(&[ca.issue(&["evil.example.com"], &key, 90)]);
        assert!(finish(&p, Some(other), vec![]).is_err());
        assert!(services(&p).iter().all(|s| s.info.self_signed));
        assert!(p.lock().system.ssl.keys.is_empty());
    }

    #[test]
    fn a_reset_makes_a_new_certificate_for_one_service() {
        let (p, _dir) = panel();
        name(&p, "host.example.com").unwrap();
        let before = services(&p);
        let Reply::Services(done) = root(&p, Op::ResetCertificate { daemon: Daemon::Ftp }).unwrap() else { panic!() };
        assert!(done[0].info.self_signed);
        assert_eq!(done[0].info.domains, ["host.example.com"]);
        let changed: Vec<bool> = services(&p).iter().zip(&before).map(|(a, b)| a.key.0 != b.key.0).collect();
        assert_eq!(changed, [false, false, true]);
        p.with_system(|s| s.setup.fail = true);
        assert!(root(&p, Op::ResetCertificate { daemon: Daemon::Mail }).is_err());
        p.with_system(|s| s.setup.certificates.clear());
        assert!(root(&p, Op::ResetCertificate { daemon: Daemon::Panel }).is_err(), "it is not set up");
    }

    #[test]
    fn a_name_without_a_domain_gets_no_certificate() {
        let (p, _dir) = panel();
        assert!(name(&p, "server").is_err());
        assert_eq!(work(&p), None);
    }
}
