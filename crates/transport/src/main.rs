//! Carries backups between this server and others, as a user of its own.
//!
//! The broker hands over open files, so this program never names a file on the
//! server. The connections are made by `curl`, which gets passwords in files
//! that only this user can read.

mod carry;

use anyhow::{Context, bail};
use panelkeel_proto::backup::{Action, AgentOp, Op, Reply, TRANSPORT_SOCKET, Work};
use panelkeel_proto::{Auth, Failure, Request, SocketBroker};
use std::fs::{self, File};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Several at once, so that a customer's slow server does not hold up the others.
const LANES: usize = 6;
const PAUSE: Duration = Duration::from_secs(5);

struct Agent {
    broker: SocketBroker<PathBuf>,
    /// For passwords and for small files, one folder for each piece of work.
    folder: PathBuf,
    /// For tests: customers may use servers in private networks.
    private: bool,
}

fn main() -> anyhow::Result<()> {
    panelkeel_log::init("transport");
    run().inspect_err(|e| panelkeel_log::error!("stopped: {e:#}"))
}

fn run() -> anyhow::Result<()> {
    let path = |name: &str, default: &str| std::env::var_os(name).map_or(PathBuf::from(default), PathBuf::from);
    let agent = Arc::new(Agent {
        broker: SocketBroker(path("PANELKEEL_TRANSPORT_SOCKET", TRANSPORT_SOCKET)),
        folder: path("STATE_DIRECTORY", "/var/lib/panelkeel-transport").join("work"),
        private: std::env::var_os("PANELKEEL_TRANSPORT_PRIVATE").is_some_and(|v| v == "1"),
    });
    if rustix::process::geteuid().is_root() {
        bail!("this program must not run as root");
    }
    // Left by a stop in the middle. It can hold passwords.
    let _ = fs::remove_dir_all(&agent.folder);
    fs::DirBuilder::new().mode(0o700).create(&agent.folder).context("making the work folder")?;
    while let Err(e) = agent.ask(AgentOp::Hello) {
        panelkeel_log::warn!("{e:#}");
        std::thread::sleep(PAUSE);
    }
    let lanes: Vec<_> = (0..LANES)
        .map(|n| {
            let agent = agent.clone();
            std::thread::spawn(move || {
                loop {
                    if let Err(e) = agent.next(n) {
                        if n == 0 {
                            panelkeel_log::warn!("{e:#}");
                        }
                        std::thread::sleep(PAUSE);
                    }
                }
            })
        })
        .collect();
    lanes.into_iter().for_each(|l| drop(l.join()));
    bail!("no lane is left")
}

impl Agent {
    fn ask(&self, op: AgentOp) -> anyhow::Result<(Reply, Option<File>)> {
        let request = Request { auth: Auth::Transport, op: panelkeel_proto::Op::Backup(Op::Agent(op)) };
        match self.broker.call_with_file(request).context("reaching the broker")? {
            (Ok(panelkeel_proto::Reply::Backup(reply)), file) => Ok((reply, file)),
            (Ok(_), _) => bail!("the broker sent an unexpected answer"),
            (Err(Failure::Rejected(m)), _) => bail!("{m}"),
            (Err(e), _) => bail!("the broker refused: {e:?}"),
        }
    }

    /// Waits for work and does it.
    fn next(&self, lane: usize) -> anyhow::Result<()> {
        let (reply, file) = self.ask(AgentOp::Next)?;
        let Reply::Work(work) = reply else { bail!("the broker sent an unexpected answer") };
        let Some(work) = work else { return Ok(()) };
        let _request = panelkeel_log::enter(panelkeel_log::Context::new("transport of a backup"));
        panelkeel_log::info!("{}: {}", work.destination.name, describe(&work));
        let folder = self.folder.join(lane.to_string());
        let _ = fs::remove_dir_all(&folder);
        fs::DirBuilder::new().mode(0o700).create(&folder).context("making the work folder")?;
        let result = carry::carry(&work, file, &folder, self.private);
        fs::remove_dir_all(&folder).context("deleting the work folder")?;
        let (problem, host_key) = match result {
            Ok(key) => (None, key),
            Err(e) => {
                let text = format!("{e:#}");
                panelkeel_log::warn!("{}: {text}", work.destination.name);
                (Some(text), None)
            }
        };
        self.ask(AgentOp::Finished { id: work.id, problem, host_key }).map(drop)
    }
}

fn describe(work: &Work) -> String {
    match &work.action {
        // Between two panels, the rest of the address is their business.
        Action::Put { path, size } => {
            format!("sending {}, {size} bytes", path.split('?').next().unwrap_or_default())
        }
        Action::Get { path } => format!("fetching {}", path.split('?').next().unwrap_or_default()),
        Action::Ask { path, .. } => format!("asking {path}"),
        Action::Delete { path, .. } => format!("deleting {path}"),
        Action::Validate => "testing".into(),
        Action::Identify => "asking for the certificate".into(),
    }
}
