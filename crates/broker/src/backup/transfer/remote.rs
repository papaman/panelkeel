//! Questions to the other server. It may be hostile: answers have a size, and
//! every value is checked before it is used.

use super::super::remote::carry;
use super::show_fingerprint;
use crate::{Panel, certificates, reject, system, validate};
use panelkeel_proto::backup::{Action, Destination, Place};
use panelkeel_proto::transfer::*;
use panelkeel_proto::{Failure, Secret};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use serde::de::DeserializeOwned;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::Ipv4Addr;
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicBool, Ordering};

const LONGEST_ANSWER: usize = 32 << 20;
const SHORT_ANSWER: usize = 4 << 20;
/// Reading what a server with many accounts has can take a while.
const QUESTION: u64 = 180;
/// The other server is silent while it reads a large database.
const SILENCE: u64 = 3600;

pub(crate) struct Remote {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub kind: Kind,
    pub login: Login,
    /// The accepted public key. Empty if an authority vouches for the server.
    pub key: String,
}

fn destination(host: &str, place: Place) -> Destination {
    Destination {
        id: String::new(),
        name: host.into(),
        disabled: false,
        reason: String::new(),
        place,
        timeout: SILENCE,
        host_key: String::new(),
    }
}

/// The fingerprint of a server that no authority vouches for. Nothing about this server or a login is sent.
pub(crate) fn identify<S: system::System>(panel: &Panel<S>, host: &str, port: u16) -> Result<Option<String>, Failure> {
    let place =
        Place::Panel { host: host.into(), port, user: String::new(), login: None, admin: true, fingerprint: None };
    match carry(panel, &destination(host, place), Action::Identify, None, 60, false)? {
        None => Ok(None),
        Some(text) => certificates::fingerprint(&text).map(|f| Some(show_fingerprint(&f))).map_err(Failure::Rejected),
    }
}

/// A value inside an address.
fn encoded(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

fn query(pairs: &[(&str, &str)]) -> String {
    pairs.iter().map(|(k, v)| format!("{k}={}", encoded(v))).collect::<Vec<_>>().join("&")
}

/// Whatever the other server writes, as one short line.
pub(crate) fn line(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(300).collect()
}

impl Remote {
    /// The name that signs in: an account does so itself if there is no administrator's login.
    fn as_user(&mut self, account: &str) {
        if self.kind == Kind::Accounts {
            self.user = account.into();
        }
    }

    pub(in crate::backup) fn place(&self) -> Destination {
        let place = Place::Panel {
            host: self.host.clone(),
            port: self.port,
            user: self.user.clone(),
            login: Some(self.login.clone()),
            admin: self.kind == Kind::Server,
            fingerprint: Some(self.key.clone()).filter(|k| !k.is_empty()),
        };
        destination(&self.host, place)
    }

    /// Fetches something and passes on what comes. `stop` ends it early.
    pub(in crate::backup) fn fetch<S: system::System>(
        &self,
        panel: &Panel<S>,
        action: Action,
        seconds: u64,
        stop: &AtomicBool,
        mut take: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<(), Failure> {
        let place = self.place();
        let (from, to) = io::pipe().map_err(super::super::problem("open a pipe"))?;
        let (mut from, to) = (File::from(OwnedFd::from(from)), File::from(OwnedFd::from(to)));
        std::thread::scope(|s| {
            let carried = s.spawn(|| carry(panel, &place, action, Some(to), seconds, false));
            let mut piece = vec![0; 1 << 16];
            let read = loop {
                if stop.load(Ordering::Relaxed) {
                    break Err(io::Error::other("It was stopped."));
                }
                // So that a silent server cannot keep this from noticing a stop.
                let second = Timespec { tv_sec: 1, tv_nsec: 0 };
                match poll(&mut [PollFd::new(&from, PollFlags::IN)], Some(&second)) {
                    Ok(0) | Err(rustix::io::Errno::INTR) => continue,
                    Ok(_) => {}
                    Err(e) => break Err(e.into()),
                }
                match from.read(&mut piece) {
                    Ok(0) => break Ok(()),
                    Ok(n) => {
                        if let Err(e) = take(&piece[..n]) {
                            break Err(e);
                        }
                    }
                    Err(e) => break Err(e),
                }
            };
            // Ends the program that carries, if it still sends.
            drop(from);
            let carried = match read {
                // Its own end is of no interest, and may take a moment.
                Err(e) => {
                    let _ = carried.join();
                    return Err(Failure::Rejected(e.to_string()));
                }
                Ok(()) => carried.join().unwrap_or_else(|_| reject("The connection broke off.")),
            };
            carried.map(drop).map_err(|e| match e {
                Failure::Rejected(m) if m.contains("error: 403") || m.contains("error: 401") => {
                    Failure::Rejected("The other server refused the login.".into())
                }
                Failure::Rejected(m) => Failure::Rejected(format!("The other server could not be read: {}", line(&m))),
                other => other,
            })
        })
    }

    fn read<S: system::System>(&self, panel: &Panel<S>, action: Action, longest: usize) -> Result<Value, Failure> {
        let mut text = Vec::new();
        self.fetch(panel, action, QUESTION, &AtomicBool::new(false), |piece| {
            if text.len() + piece.len() > longest {
                return Err(io::Error::other("The other server's answer is too long."));
            }
            text.extend_from_slice(piece);
            Ok(())
        })?;
        serde_json::from_slice(&text)
            .map_err(|_| Failure::Rejected("The other server's answer is not that of this panel.".into()))
    }

    /// Calls a server function with values that must not be in an address. Returns its data.
    pub fn call<S: system::System>(
        &self,
        panel: &Panel<S>,
        function: &str,
        form: &[(&str, &str)],
    ) -> Result<Value, Failure> {
        let form = [form, &[("api.version", "1")]].concat();
        let form = form.into_iter().map(|(k, v)| (k.to_owned(), Secret(v.to_owned()))).collect();
        let action = Action::Ask { path: format!("json-api/{function}"), form };
        let mut answer = self.read(panel, action, SHORT_ANSWER)?;
        if answer["metadata"]["result"] != 1 {
            return reject(format!(
                "The other server refused: {}",
                line(answer["metadata"]["reason"].as_str().unwrap_or("it gave no reason"))
            ));
        }
        Ok(answer["data"].take())
    }

    /// Calls a function of the other panel, and returns this part of its data.
    fn ask<S: system::System, T: DeserializeOwned>(
        &self,
        panel: &Panel<S>,
        function: &str,
        pairs: &[(&str, &str)],
        part: &str,
    ) -> Result<T, Failure> {
        let path = match self.kind {
            Kind::Server => {
                format!("json-api/panelkeel_{function}?{}", query(&[pairs, &[("api.version", "1")]].concat()))
            }
            Kind::Accounts => format!("execute/PanelKeel/{function}?{}", query(pairs)),
        };
        let mut answer = self.read(panel, Action::Get { path }, LONGEST_ANSWER)?;
        let strange = || Failure::Rejected("The other server's answer is not that of this panel.".into());
        let (good, why) = match self.kind {
            Kind::Server => {
                (answer["metadata"]["result"] == 1, answer["metadata"]["reason"].as_str().unwrap_or_default())
            }
            Kind::Accounts => (answer["status"] == 1, answer["errors"][0].as_str().unwrap_or_default()),
        };
        if !good {
            return reject(format!("The other server refused: {}", line(why)));
        }
        serde_json::from_value(answer["data"][part].take()).map_err(|_| strange())
    }

    pub fn overview<S: system::System>(&mut self, panel: &Panel<S>) -> Result<Overview, Failure> {
        let mut found: Overview = self.ask(panel, "transfer_overview", &[], "overview")?;
        if found.format != FORMAT {
            return reject("The other server has another version of the panel. Update both.");
        }
        let good = |name: &String| validate::package(name).is_ok();
        found.accounts.retain(|a| validate::username(&a.user).is_ok());
        found.packages.retain(|n, _| good(n));
        found.feature_lists.retain(|n, _| good(n));
        found.resellers.retain(|r| found.accounts.iter().any(|a| a.user == r.user));
        for a in &mut found.accounts {
            for text in [&mut a.domain, &mut a.owner, &mut a.package, &mut a.ip] {
                *text = line(text);
            }
        }
        (found.version, found.hostname) = (line(&found.version), line(&found.hostname));
        Ok(found)
    }

    pub fn archive<S: system::System>(
        &mut self,
        panel: &Panel<S>,
        a: &Account,
        id: &str,
        seconds: u64,
        stop: &AtomicBool,
        take: impl FnMut(&[u8]) -> io::Result<()>,
    ) -> Result<(), Failure> {
        self.as_user(&a.user);
        let mut pairs = vec![("account", a.user.as_str()), ("id", id)];
        for (skipped, name) in [(a.skip.home, "home"), (a.skip.databases, "databases")] {
            if skipped {
                pairs.push(("skip", name));
            }
        }
        let path = format!("transfer/archive?{}", query(&pairs));
        self.fetch(panel, Action::Get { path }, seconds, stop, take)
    }

    pub fn receipt<S: system::System>(
        &mut self,
        panel: &Panel<S>,
        account: &str,
        id: &str,
    ) -> Result<Receipt, Failure> {
        self.as_user(account);
        let mut r: Receipt = self.ask(panel, "transfer_receipt", &[("account", account), ("id", id)], "receipt")?;
        r.problem = line(&r.problem);
        for list in [&mut r.left_out, &mut r.databases] {
            list.truncate(200);
            list.iter_mut().for_each(|t| *t = line(t));
        }
        Ok(r)
    }

    pub fn readdress<S: system::System>(
        &mut self,
        panel: &Panel<S>,
        account: &str,
        from: Ipv4Addr,
        to: Ipv4Addr,
    ) -> Result<BTreeMap<String, u64>, Failure> {
        let (from, to) = (from.to_string(), to.to_string());
        self.ask(panel, "transfer_readdress", &[("account", account), ("from", &from), ("to", &to)], "zones")
    }
}
