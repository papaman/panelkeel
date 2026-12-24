//! Scripts that restart one service each.

use super::{Arguments, Done, Panel, Script, rows};

/// The documented names, and the service behind each. Several names are one program here.
const NAMES: &[(&str, &str)] = &[
    ("restartsrv_apache", "httpd"),
    ("restartsrv_apache_php_fpm", "apache_php_fpm"),
    ("restartsrv_clamd", "clamd"),
    ("restartsrv_cpanel", "cpsrvd"),
    ("restartsrv_cpgreylistd", "cPGreyList"),
    ("restartsrv_cpsrvd", "cpsrvd"),
    ("restartsrv_crond", "crond"),
    ("restartsrv_dovecot", "imap"),
    ("restartsrv_exim", "exim"),
    ("restartsrv_ftpd", "ftpd"),
    ("restartsrv_ftpserver", "ftpd"),
    ("restartsrv_httpd", "httpd"),
    ("restartsrv_imap", "imap"),
    ("restartsrv_ipaliases", "ipaliases"),
    ("restartsrv_lmtp", "lmtp"),
    ("restartsrv_mysql", "mysql"),
    ("restartsrv_mysqld", "mysql"),
    ("restartsrv_named", "named"),
    ("restartsrv_nscd", "nscd"),
    ("restartsrv_openssh", "sshd"),
    ("restartsrv_pdns", "named"),
    ("restartsrv_pop", "pop"),
    ("restartsrv_pop3", "pop"),
    ("restartsrv_postgres", "postgresql"),
    ("restartsrv_postgresql", "postgresql"),
    ("restartsrv_powerdns", "named"),
    ("restartsrv_rsyslog", "rsyslogd"),
    ("restartsrv_rsyslogd", "rsyslogd"),
    ("restartsrv_spamd", "spamd"),
    ("restartsrv_sshd", "sshd"),
];

const fn script(name: &'static str) -> Script {
    Script {
        name,
        folder: "scripts",
        usage: "[--check | --start | --restart] [--hard] [--notconfigured-ok]
Restarts the service after a test of its configuration. If the test fails, the service goes on as it is.
--check only says whether it runs, and ends with 1 if it does not.
--start does nothing if it runs. --notconfigured-ok: a service that is not installed is no error.
--graceful and --reload do a full restart, which is the only kind here. --stop is refused.",
        run,
        values: &[],
        switches: &["check", "graceful", "hard", "notconfigured-ok", "reload", "restart", "start", "stop"],
    }
}

const ALL: [Script; NAMES.len()] = {
    let mut all = [const { script("") }; NAMES.len()];
    let mut n = 0;
    while n < NAMES.len() {
        all[n] = script(NAMES[n].0);
        n += 1;
    }
    all
};
pub const SCRIPTS: &[Script] = &ALL;

fn run(p: &Panel, args: Arguments) -> Done {
    args.at_most(0)?;
    let known = NAMES.iter().find(|(name, _)| *name == args.script);
    let service = known.ok_or("This script has no service.")?.1;
    if args.has("stop") {
        return Err(format!(
            "The panel would start the service again. This switches it off: \
             whmapi1 configureservice service={service} enabled=0"
        ));
    }
    let known = p.server("panelkeel_services", &[])?;
    let now = rows(&known["data"]["service"]).iter().find(|s| s["name"] == service);
    let now = now.ok_or_else(|| format!("This server has no service “{service}”."))?;
    if now["installed"] != 1 {
        let why = format!("The service “{service}” is not installed.");
        if args.has("notconfigured-ok") {
            println!("{why}");
            return Ok(());
        }
        return Err(why);
    }
    let runs = now["running"] == 1;
    if args.has("check") || (args.has("start") && runs) {
        if runs {
            println!("The service “{service}” runs.");
            return Ok(());
        }
        return Err(format!("The service “{service}” does not run."));
    }
    for gentle in ["graceful", "reload"] {
        if args.has(gentle) {
            eprintln!("--{gentle} had no effect: the service is restarted in full.");
        }
    }
    let done = p.server("restartservice", &[("service", service)])?;
    print!("{}", done["data"]["output"].as_str().unwrap_or_default());
    Ok(())
}
