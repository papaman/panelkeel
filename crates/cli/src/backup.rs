//! `panelkeel-backup`: runs the scheduled backup of all accounts now, as root.

use anyhow::bail;
use panelkeel_proto::backup::{Op, Stage};

const HELP: &str = "Usage: panelkeel-backup [--force]
Backs up all accounts that take part, by the settings for scheduled backups.
Without --force only what is due today.";

fn main() -> anyhow::Result<()> {
    let mut force = false;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--force" => force = true,
            "--help" => {
                println!("{HELP}");
                return Ok(());
            }
            other => bail!("the option {other} is not supported, see --help"),
        }
    }
    let job = panelkeel_cli::jobs::run(Op::Run { force })?;
    if job.stage == Stage::Failed {
        bail!("{}", job.problem);
    }
    if !job.problem.is_empty() {
        println!("{}", job.problem);
    }
    Ok(())
}
