//! Requests certificates for websites from an ACME authority such as Let's Encrypt.
//!
//! Runs without privileges, as a user of its own. The broker decides which
//! names need a certificate, makes the private keys and keeps them, publishes
//! the answers to the authority's challenges, and checks and installs the
//! result. This program only talks to the authority, which the broker cannot
//! do because it has no network.

use anyhow::{Context, bail};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Error, Identifier, NewAccount, NewOrder, Order,
    OrderStatus, RetryPolicy,
};
use panelkeel_proto::ssl::{AgentOp, Op, Problem, Reply, Work};
use panelkeel_proto::{Auth, Broker, Failure, Request, SocketBroker};
use rustls_pki_types::{CertificateSigningRequestDer, pem::PemObject};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, lookup_host};
use tokio::time::{sleep, timeout};

const ROUND: Duration = Duration::from_secs(60);
const RATE_LIMITED: Duration = Duration::from_secs(3600);
const UNREACHABLE: Duration = Duration::from_secs(600);
const STEP: Duration = Duration::from_secs(10);

struct Config {
    /// The authority's directory address. There is no default, so that no
    /// machine contacts a real authority by accident.
    directory: String,
    contact: Option<String>,
    /// Certificate of a private authority's own HTTPS server.
    root: Option<PathBuf>,
    account: PathBuf,
    socket: PathBuf,
}

impl Config {
    fn read() -> anyhow::Result<Self> {
        let env = |n: &str| std::env::var(n).ok().filter(|v| !v.is_empty());
        if env("PANELKEEL_ACME_TERMS").as_deref() != Some("accepted") {
            bail!("read the authority's terms of service, then set PANELKEEL_ACME_TERMS=accepted");
        }
        let directory =
            env("PANELKEEL_ACME_DIRECTORY").context("set PANELKEEL_ACME_DIRECTORY to the authority's address")?;
        if !directory.starts_with("https://") {
            bail!("PANELKEEL_ACME_DIRECTORY must begin with https://");
        }
        Ok(Self {
            directory,
            contact: env("PANELKEEL_ACME_CONTACT").map(|c| format!("mailto:{c}")),
            root: env("PANELKEEL_ACME_ROOT").map(Into::into),
            account: env("PANELKEEL_ACME_ACCOUNT").unwrap_or("/var/lib/panelkeel-autossl/account.json".into()).into(),
            socket: env("PANELKEEL_AUTOSSL_SOCKET").unwrap_or(panelkeel_proto::ssl::AUTOSSL_SOCKET.into()).into(),
        })
    }

    /// Puts the account aside, so that the next round registers a new one. The old
    /// one is kept, because certificates can only be revoked with it.
    fn forget(&self) -> anyhow::Result<()> {
        panelkeel_log::info!("an administrator asked for a new account at the authority");
        match fs::rename(&self.account, self.account.with_extension("before")) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e).context("putting the account aside"),
            _ => Ok(()),
        }
    }

    /// Loads the account at this authority, or registers one.
    async fn sign_in(&self) -> anyhow::Result<Account> {
        let builder = || match &self.root {
            Some(root) => Account::builder_with_root(root),
            None => Account::builder(),
        };
        let saved: Option<Value> = match fs::read(&self.account) {
            Ok(bytes) => Some(serde_json::from_slice(&bytes).context("reading the account file")?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).context("reading the account file"),
        };
        if let Some(mut saved) = saved.filter(|s| s["directory"] == self.directory.as_str()) {
            let credentials: AccountCredentials = serde_json::from_value(saved["credentials"].take())?;
            return Ok(builder()?.from_credentials(credentials).await?);
        }
        let contact: Vec<&str> = self.contact.as_deref().into_iter().collect();
        let new = NewAccount { contact: &contact, terms_of_service_agreed: true, only_return_existing: false };
        let (account, credentials) = builder()?.create(&new, self.directory.clone(), None).await?;
        let text = serde_json::to_vec(&json!({ "directory": self.directory, "credentials": credentials }))?;
        let tmp = self.account.with_extension("new");
        let _ = fs::remove_file(&tmp);
        let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        file.write_all(&text)?;
        file.sync_all()?;
        fs::rename(&tmp, &self.account)?;
        Ok(account)
    }
}

/// Why an order gave no certificate.
enum Stop {
    /// These names cannot be validated. The others may still work.
    Names(Vec<Problem>),
    Order(String),
    /// Nothing to do with the website, so everything waits.
    Pause(Duration, String),
}

impl From<Error> for Stop {
    fn from(e: Error) -> Self {
        match &e {
            Error::Api(p) if p.r#type.as_deref().is_some_and(|t| t.ends_with(":rateLimited")) => {
                Self::Pause(RATE_LIMITED, e.to_string())
            }
            Error::Api(p) if p.status.is_some_and(|s| s >= 500) => Self::Pause(UNREACHABLE, e.to_string()),
            Error::Api(p) => {
                let names: Vec<Problem> = p
                    .subproblems
                    .iter()
                    .filter_map(|s| match &s.identifier {
                        Some(Identifier::Dns(d)) => Some(Problem {
                            domain: d.clone(),
                            text: s.detail.clone().unwrap_or_else(|| "The authority refused this name.".into()),
                        }),
                        _ => None,
                    })
                    .collect();
                if names.is_empty() { Self::Order(e.to_string()) } else { Self::Names(names) }
            }
            Error::Timeout(_) => Self::Order("The authority took too long.".into()),
            _ => Self::Pause(UNREACHABLE, e.to_string()),
        }
    }
}

struct Agent {
    config: Config,
    broker: SocketBroker<PathBuf>,
}

impl Agent {
    fn ask(&self, op: AgentOp) -> anyhow::Result<Reply> {
        let request = Request { auth: Auth::AutoSsl, op: panelkeel_proto::Op::Ssl(Op::Agent(op)) };
        match self.broker.call(request).context("reaching the broker")? {
            Ok(panelkeel_proto::Reply::Ssl(reply)) => Ok(reply),
            Ok(_) => bail!("the broker sent an unexpected answer"),
            Err(Failure::Rejected(m)) => bail!("{m}"),
            Err(e) => bail!("the broker refused: {e:?}"),
        }
    }

    fn tell(&self, op: AgentOp) -> Result<(), Stop> {
        self.ask(op).map(|_| ()).map_err(|e| Stop::Order(e.to_string()))
    }

    /// Works until nothing is left. Returns how long to wait.
    async fn round(&self, account: &Account) -> anyhow::Result<Option<Duration>> {
        loop {
            let hello = AgentOp::Hello {
                directory: self.config.directory.clone(),
                account: account.id().into(),
                pid: std::process::id(),
            };
            if let Reply::Register = self.ask(hello)? {
                return Ok(None);
            }
            let Reply::Work(work) = self.ask(AgentOp::NextWork)? else { bail!("the broker sent an unexpected answer") };
            let Some(work) = work else { return Ok(Some(ROUND)) };
            // This program does one thing at a time, on one thread.
            let _request = panelkeel_log::enter(panelkeel_log::Context::new("automatic certificate"));
            panelkeel_log::info!("{}: asking for a certificate for {}", work.site, work.names.join(", "));
            let (certificate, problems) = match self.issue(account, &work).await {
                Ok(done) => done,
                Err((wait, why)) => {
                    panelkeel_log::warn!("waiting {} minutes: {why}", wait.as_secs() / 60);
                    return Ok(Some(wait));
                }
            };
            for p in &problems {
                panelkeel_log::warn!("{}: {}: {}", work.site, p.domain, p.text);
            }
            let issued = certificate.is_some();
            match self.ask(AgentOp::Finished {
                user: work.user.clone(),
                site: work.site.clone(),
                certificate,
                problems,
            }) {
                Ok(_) if issued => panelkeel_log::info!("{}: certificate installed", work.site),
                Ok(_) => {}
                Err(e) => panelkeel_log::error!("{}: {e:#}", work.site),
            }
        }
    }

    /// Orders a certificate for as many of the names as possible.
    async fn issue(
        &self,
        account: &Account,
        work: &Work,
    ) -> Result<(Option<String>, Vec<Problem>), (Duration, String)> {
        let (mut names, mut problems) = (Vec::new(), Vec::new());
        for name in &work.names {
            // The authority checks a wildcard in the DNS, not where it leads.
            if name.starts_with("*.") {
                names.push(name.clone());
                continue;
            }
            match self.points_here(account, name).await {
                Ok(()) => names.push(name.clone()),
                Err(text) => problems.push(Problem { domain: name.clone(), text }),
            }
        }
        // Without these names the new certificate would be the same as the old one.
        while names.iter().any(|n| !work.covered.contains(n)) {
            match self.order(account, work, &names).await {
                Ok(certificate) => return Ok((Some(certificate), problems)),
                Err(Stop::Names(bad)) => {
                    let before = names.len();
                    names.retain(|n| !bad.iter().any(|b| b.domain == *n));
                    problems.extend(bad);
                    if names.len() == before {
                        break;
                    }
                }
                Err(Stop::Order(text)) => {
                    problems.push(Problem { domain: names[0].clone(), text });
                    break;
                }
                Err(Stop::Pause(wait, why)) => return Err((wait, why)),
            }
        }
        Ok((None, problems))
    }

    /// Asks this server for a test answer under the name. Authorities limit
    /// failures, so a name that clearly leads elsewhere is not sent to them.
    async fn points_here(&self, account: &Account, name: &str) -> Result<(), String> {
        let addresses: HashSet<_> = match timeout(STEP, lookup_host((name, 80))).await {
            Ok(Ok(found)) => found.collect(),
            _ => return Err("The name has no address in DNS.".into()),
        };
        let token = format!("panelkeel-check-{}", std::process::id());
        let response = format!("{token}.{}", account.key_thumbprint());
        self.ask(AgentOp::PublishChallenge { token: token.clone(), response: response.clone() })
            .map_err(|e| e.to_string())?;
        let mut result = Ok(());
        for address in addresses.into_iter().take(8) {
            // Without an answer nothing is known: some networks cannot reach
            // their own public address. The authority then finds out.
            if let Ok(Ok(answer)) = timeout(STEP, get(address, name, &token)).await {
                let status = answer.split(' ').nth(1).unwrap_or_default().to_owned();
                // A redirect may come from a proxy in front of this server.
                if !answer.contains(&response) && !status.starts_with('3') {
                    result = Err(format!("The name leads to another server ({}, status {status}).", address.ip()));
                }
            }
        }
        let _ = self.ask(AgentOp::RemoveChallenge { token });
        result
    }

    async fn order(&self, account: &Account, work: &Work, names: &[String]) -> Result<String, Stop> {
        let identifiers: Vec<Identifier> = names.iter().map(|n| Identifier::Dns(n.clone())).collect();
        let mut order = account.new_order(&NewOrder::new(&identifiers)).await?;
        let mut tokens = Vec::new();
        let validated = self.validate(&mut order, work, &mut tokens).await;
        for token in tokens {
            let _ = self.ask(AgentOp::RemoveChallenge { token });
        }
        if names.iter().any(|n| n.starts_with("*.")) {
            let _ = self.ask(AgentOp::RemoveRecord { user: work.user.clone(), site: work.site.clone() });
        }
        validated?;
        let request =
            AgentOp::CreateRequest { user: work.user.clone(), site: work.site.clone(), names: names.to_vec() };
        let Ok(Reply::Request(request)) = self.ask(request) else {
            return Err(Stop::Order("The broker made no signing request.".into()));
        };
        let der = CertificateSigningRequestDer::from_pem_slice(request.as_bytes())
            .map_err(|_| Stop::Order("The signing request is damaged.".into()))?;
        order.finalize_csr(&der).await?;
        Ok(order.poll_certificate(&patience()).await?)
    }

    async fn validate(&self, order: &mut Order, work: &Work, tokens: &mut Vec<String>) -> Result<(), Stop> {
        let mut all = order.authorizations();
        while let Some(next) = all.next().await {
            let mut authorization = next?;
            if authorization.status != AuthorizationStatus::Pending {
                continue;
            }
            if authorization.wildcard {
                let name = authorization.identifier().to_string();
                let Some(mut challenge) = authorization.challenge(ChallengeType::Dns01) else {
                    return Err(Stop::Order("The authority does not offer validation over DNS.".into()));
                };
                let (user, site) = (work.user.clone(), work.site.clone());
                let value = challenge.key_authorization().dns_value();
                let record = AgentOp::PublishRecord { user, site, name: name.clone(), value };
                if let Err(e) = self.ask(record) {
                    return Err(Stop::Names(vec![Problem { domain: name, text: e.to_string() }]));
                }
                challenge.set_ready().await?;
                continue;
            }
            let Some(mut challenge) = authorization.challenge(ChallengeType::Http01) else {
                return Err(Stop::Order("The authority does not offer validation over HTTP.".into()));
            };
            let token = challenge.token.clone();
            tokens.push(token.clone());
            let response = challenge.key_authorization().as_str().to_owned();
            self.tell(AgentOp::PublishChallenge { token, response })?;
            challenge.set_ready().await?;
        }
        let failed = match order.poll_ready(&patience()).await {
            Ok(OrderStatus::Ready) => return Ok(()),
            Ok(_) => Stop::Order("The authority refused the order.".into()),
            Err(e) => e.into(),
        };
        // The order only says that it failed. The names say why.
        let mut bad = Vec::new();
        let mut all = order.authorizations();
        while let Some(Ok(mut authorization)) = all.next().await {
            let Ok(state) = authorization.refresh().await else { continue };
            if state.status == AuthorizationStatus::Invalid {
                let why = state.challenges.iter().find_map(|c| c.error.as_ref()?.detail.clone());
                bad.push(Problem {
                    domain: state.identifier().to_string(),
                    text: why.unwrap_or_else(|| "The authority could not validate this name.".into()),
                });
            }
        }
        Err(if bad.is_empty() { failed } else { Stop::Names(bad) })
    }
}

fn patience() -> RetryPolicy {
    RetryPolicy::default().timeout(Duration::from_secs(90))
}

/// The start of the answer to a plain HTTP request.
async fn get(address: std::net::SocketAddr, name: &str, token: &str) -> std::io::Result<String> {
    let mut stream = TcpStream::connect(address).await?;
    let request = format!(
        "GET /.well-known/acme-challenge/{token} HTTP/1.1\r\nHost: {name}\r\nUser-Agent: panelkeel-autossl\r\n\
         Connection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let mut answer = Vec::new();
    stream.take(4096).read_to_end(&mut answer).await?;
    Ok(String::from_utf8_lossy(&answer).into_owned())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    panelkeel_log::init("autossl");
    run().await.inspect_err(|e| panelkeel_log::error!("stopped: {e:#}"))
}

async fn run() -> anyhow::Result<()> {
    // For tests and for running by hand: one round, then the end.
    let once = std::env::args().any(|a| a == "--once");
    let config = Config::read()?;
    let agent = Agent { broker: SocketBroker(config.socket.clone()), config };
    let mut account = None;
    loop {
        let signed_in = match account.take() {
            Some(a) => Ok(a),
            None => agent.config.sign_in().await.context("signing in to the authority"),
        };
        let (result, retry) = match signed_in {
            Ok(a) => match agent.round(account.insert(a)).await {
                Ok(Some(wait)) => (Ok(wait), ROUND),
                Ok(None) => {
                    account = None;
                    (agent.config.forget().map(|()| Duration::ZERO), ROUND)
                }
                Err(e) => (Err(e), ROUND),
            },
            Err(e) => (Err(e), UNREACHABLE),
        };
        let wait = match result {
            Ok(wait) => wait,
            Err(e) if once => return Err(e),
            Err(e) => {
                panelkeel_log::error!("{e:#}");
                retry
            }
        };
        if once {
            return Ok(());
        }
        sleep(wait).await;
    }
}
