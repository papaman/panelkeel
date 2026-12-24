//! `pkgacct`: makes an archive of one account, as root.

use anyhow::{Context, bail};
use panelkeel_proto::backup::{Op, Skip, Stage};
use std::process::ExitCode;

const HELP: &str = "Usage: pkgacct [OPTIONS] USER [FOLDER]
Makes FOLDER/cpmove-USER.tar.gz with everything that this server keeps for the account.
Without a folder it is /home. Only root may be able to change the folder.

  --nocompress      makes a .tar file
  --skiphomedir     leaves out the files
  --skipacctdb      leaves out the databases (also --skipmysql)
  --skipcron        leaves out the cron jobs
  --skipdnszones    leaves out the DNS records
  --skipdomains     leaves out all domains but the main one
  --skipftpusers    leaves out the FTP accounts
  --skipmail --skipmailconfig
                    leave out mailboxes with their messages, forwarders and filters
  --skippasswd      leaves out the password
  --skipshell       leaves out whether the account has a shell
  --skipssl         leaves out keys and certificates

Exit status: 0 is good, 1 is no archive, 2 is an archive where the content of a database is missing.";

/// Options for what an archive of this server never has.
const NEVER_THERE: &[&str] = &[
    "--skipapitokens",
    "--skipauthnlinks",
    "--skipbwdata",
    "--skipintegrationlinks",
    "--skiplinkednodes",
    "--skiplocale",
    "--skiplogs",
    "--skipmailman",
    "--skippgsql",
    "--skipresellerconfig",
    "--skipuserdata",
];

fn run() -> anyhow::Result<u8> {
    let (mut skip, mut messages, mut compress, mut names) = (Skip::default(), false, true, Vec::new());
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--help" => {
                println!("{HELP}");
                return Ok(0);
            }
            "--nocompress" => compress = false,
            "--skiphomedir" => skip.home = true,
            "--skipacctdb" | "--skipmysql" => skip.databases = true,
            "--skipdnszones" => skip.dns = true,
            "--skipdomains" => skip.domains = true,
            "--skipmail" => messages = true,
            "--skipmailconfig" => skip.mail = true,
            "--skippasswd" => skip.password = true,
            "--skipcron" => skip.cron = true,
            "--skipftpusers" => skip.ftp = true,
            "--skipshell" => skip.shell = true,
            "--skipssl" => skip.ssl = true,
            other if NEVER_THERE.contains(&other) => {}
            other if other.starts_with('-') => bail!("the option {other} is not supported, see --help"),
            _ => names.push(arg),
        }
    }
    if skip.mail != messages {
        bail!("mailboxes and their messages can only be left out together: use --skipmail and --skipmailconfig");
    }
    let mut names = names.into_iter();
    let user = names.next().context("name an account, or use --help")?;
    let folder = names.next();
    if names.next().is_some() {
        bail!("name one account and one folder");
    }
    let job = panelkeel_cli::jobs::run(Op::Pack { user, folder, compress, skip })?;
    if job.stage == Stage::Failed {
        bail!("{}", job.problem);
    }
    println!("{}", job.file);
    if job.problem.is_empty() {
        return Ok(0);
    }
    eprintln!("pkgacct: {}", job.problem);
    Ok(2)
}

fn main() -> ExitCode {
    run().map_or_else(
        |e| {
            eprintln!("pkgacct: {e:#}");
            ExitCode::FAILURE
        },
        ExitCode::from,
    )
}
