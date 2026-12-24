//! For commands that start work on backups and show its log until it ends.

use anyhow::{anyhow, bail};
use panelkeel_proto::backup::{Job, Op, Reply, Stage};
use panelkeel_proto::{self as proto, Auth, Broker, Failure, Request, SocketBroker};
use std::io::Write;
use std::time::Duration;

fn call(broker: &dyn Broker, op: Op) -> anyhow::Result<Reply> {
    match broker.call(Request { auth: Auth::LocalRoot, op: proto::Op::Backup(op) })? {
        Ok(proto::Reply::Backup(r)) => Ok(r),
        Ok(_) => bail!("the server's account service sent an unexpected answer"),
        Err(Failure::Rejected(m)) => Err(anyhow!(m)),
        Err(_) => bail!("this command must run as root"),
    }
}

/// Starts the work, and returns its number at once.
pub fn start(broker: &dyn Broker, op: Op) -> anyhow::Result<String> {
    let Reply::Id(id) = call(broker, op)? else { bail!("the server's account service sent an unexpected answer") };
    Ok(id)
}

/// Starts the work, and returns when it has ended.
pub fn run(op: Op) -> anyhow::Result<Job> {
    let socket = std::env::var("PANELKEEL_SOCKET").unwrap_or_else(|_| proto::DEFAULT_SOCKET.into());
    follow(&SocketBroker(socket), op)
}

pub fn follow(broker: &dyn Broker, op: Op) -> anyhow::Result<Job> {
    let id = start(broker, op)?;
    eprintln!("This goes on as job {id} if you stop the command.");
    let mut shown = 0;
    loop {
        // The state first: what is logged later than that is then not lost.
        let Reply::Jobs(all) = call(broker, Op::Jobs { kinds: vec![] })? else { bail!("unexpected answer") };
        let job = all.into_iter().find(|j| j.id == id).ok_or_else(|| anyhow!("the job {id} is gone"))?;
        if let Reply::Log(log) = call(broker, Op::Log { id: id.clone() })? {
            print!("{}", log.get(shown..).unwrap_or_default());
            std::io::stdout().flush()?;
            shown = log.len();
        }
        if matches!(job.stage, Stage::Done | Stage::Failed) {
            return Ok(job);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
