//! `restorepkg`: restores an account from an archive, as root.

use anyhow::{Context, bail};
use panelkeel_proto::backup::{Op, Options, Stage};
use std::path::Path;

const HELP: &str = "Usage: restorepkg [OPTIONS] FILE|USER
Restores an account from an archive that this panel made. For a user name it looks for
cpmove-USER.tar.gz or cpmove-USER.tar in /home and /root.

  --newuser=NAME        gives the account another name
  --skipaccount         restores onto the account that exists (also --force)
  --restricted          the archive is not trusted: this server's limits count, and there is no shell
  --unrestricted        the archive is trusted (this is the default)
  --disable=NAME,NAME   leaves out Mail, Mysql or Domains

Exit status: 0 is a restored account, even if parts were left out. The last lines name them.";

fn find(name: &str) -> anyhow::Result<String> {
    if name.contains('/') || name.contains('.') {
        let path = std::path::absolute(name)?;
        return Ok(path.to_str().context("the name of the file is not text")?.into());
    }
    let places =
        ["/home", "/root"].into_iter().flat_map(|f| ["tar.gz", "tar"].map(|e| format!("{f}/cpmove-{name}.{e}")));
    places.into_iter().find(|p| Path::new(p).exists()).with_context(|| format!("there is no archive of {name}"))
}

fn main() -> anyhow::Result<()> {
    let (mut options, mut names) = (Options::default(), Vec::new());
    for arg in std::env::args().skip(1) {
        match arg.split_once('=').map_or((arg.as_str(), None), |(k, v)| (k, Some(v))) {
            ("--help", None) => {
                println!("{HELP}");
                return Ok(());
            }
            ("--newuser", Some(name)) => options.user = Some(name.into()),
            ("--skipaccount" | "--force", None) => options.overwrite = true,
            ("--restricted", None) => options.restricted = true,
            ("--unrestricted", None) => options.restricted = false,
            // There is one address.
            ("--ip", Some("n")) | ("--mail_location", Some(".local")) => {}
            ("--disable", Some(list)) => {
                for module in list.split(',') {
                    match module {
                        "Mail" => options.mail = false,
                        "Mysql" => options.databases = false,
                        "Domains" => options.subdomains = false,
                        _ => bail!("“{module}” cannot be left out"),
                    }
                }
            }
            (option, _) if option.starts_with('-') => bail!("the option {arg} is not supported, see --help"),
            _ => names.push(arg),
        }
    }
    let [name] = names.as_slice() else { bail!("name one archive or account, or use --help") };
    let job = panelkeel_cli::jobs::run(Op::RestoreArchive { path: find(name)?, options, delete: false })?;
    if job.stage == Stage::Failed {
        bail!("{}", job.problem);
    }
    let end = if job.problem.is_empty() { "Everything in the archive is back." } else { job.problem.as_str() };
    println!("The account {} was restored. {end}", job.user);
    Ok(())
}
