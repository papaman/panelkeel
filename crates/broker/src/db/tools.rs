//! Web tools for databases. They run as the account's own system user, in PHP
//! processes apart from the websites'. Only the panel's web service can reach them.
//!
//! The database servers let that system user in through their sockets, so there
//! is no password that the tool, the browser or a file could give away.

use super::far::Remote;
use super::{Fault, failed, undo};
use crate::{Inner, internal, random_text, reject, sites, system};
use panelkeel_places::here;
use panelkeel_proto::db::{Reply, Tool};
use panelkeel_proto::{Failure, Secret};
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, chown};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Outside the home directories, because root writes here. Nothing in it is needed to restore an account.
const FOLDER: &str = "/var/lib/panelkeel-databases";
const ADMINER: &str = "/usr/share/adminer/adminer.php";

impl<S: system::System> Inner<S> {
    /// The account exists and is not suspended.
    pub(super) fn active(&self, account: &str) -> Result<(), Failure> {
        match self.account(account)?.suspension {
            Some(_) => reject("The account is suspended."),
            None => Ok(()),
        }
    }

    pub(super) fn open_tool(&mut self, account: &str, tool: Tool) -> Result<Reply, Failure> {
        self.active(account)?;
        match tool {
            Tool::PhpMyAdmin => self.prepare_login(account)?,
            Tool::Adminer => self.prepare_pg_login(account)?,
        }
        let password = self.db().login_passwords.get(account).cloned();
        let socket = self
            .system
            .db_tool(account, tool, password.as_ref().map(|p| p.0.as_str()))
            .map_err(failed("start the web tool"))?;
        Ok(Reply::Tool { socket })
    }

    fn prepare_login(&mut self, account: &str) -> Result<(), Failure> {
        let databases: Vec<String> = self.db().databases_of(account).map(|(n, _)| n.clone()).collect();
        if databases.is_empty() {
            return reject("The account has no database yet.");
        }
        if self.db().logins.contains(account) {
            return Ok(());
        }
        // This machine's server knows the system user. Another one needs a password, which the tool gets from root.
        let password = if self.db().is_remote() {
            let letters = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
            Some(random_text(40, letters).map_err(internal("generate a password"))?)
        } else {
            None
        };
        self.system
            .db_login_create(account, password.as_deref())
            .map_err(failed("create the user for the web tools"))?;
        let ready = databases.iter().try_for_each(|d| self.system.db_grant(d, account, &super::everything()));
        let ready = ready.and_then(|()| {
            Ok(self.save_db(|s| {
                s.logins.insert(account.into());
                if let Some(p) = password {
                    s.login_passwords.insert(account.into(), Secret(p));
                }
            })?)
        });
        ready.map_err(|e| {
            undo("the user for the web tools", self.system.db_user_drop(account));
            failed("open the databases for the web tools")(e)
        })
    }
}

/// What the web tools need from PHP.
const EXTENSIONS: &[&str] = &["mysqli", "pgsql", "mbstring"];

fn pool_name(account: &str) -> String {
    format!("panelkeel-{account}-db")
}

fn folder(account: &str) -> PathBuf {
    Path::new(FOLDER).join("accounts").join(account)
}

/// `web` is the user of the panel's web service, the only one that may connect.
fn pool(account: &str, web: u32, socket: &str, remote: Option<(&Remote, &str)>, server: &str) -> String {
    // The file is root's alone. The password is one of letters and digits, for this account's own databases.
    let remote = remote.map_or(String::new(), |(r, password)| {
        format!(
            "env[PANELKEEL_DB_HOST] = \"{}\"\nenv[PANELKEEL_DB_PORT] = {}\nenv[PANELKEEL_DB_PASSWORD] = {password}\n",
            r.host, r.port
        )
    });
    let (name, folder) = (pool_name(account), folder(account));
    let folder = folder.display();
    let phpmyadmin = here().phpmyadmin;
    // Its settings, and what one of the packages prepared outside of the program's folder.
    let conf = if here().is_red_hat() { "/etc/phpMyAdmin/:/var/lib/phpMyAdmin/cache" } else { "/etc/phpmyadmin" };
    format!(
        "; Written by the panel. Changes here are overwritten.
[{name}]
user = {account}
group = {account}
listen = /run/php/{name}.sock
listen.owner = {web}
listen.group = root
listen.mode = 0600
pm = ondemand
pm.max_children = 4
pm.process_idle_timeout = 60s
pm.max_requests = 200
request_terminate_timeout = 1200
security.limit_extensions = .php
env[PANELKEEL_ACCOUNT] = {account}
env[PANELKEEL_DB_SOCKET] = {socket}
{remote}env[PANELKEEL_PG_SERVER] = {server}
env[PANELKEEL_DB_TEMP] = {folder}/tmp
php_admin_value[open_basedir] = {phpmyadmin}/:/usr/share/adminer/:/usr/share/php/:/usr/share/javascript/:{conf}/:{FOLDER}/tools/:{folder}/
php_admin_value[sys_temp_dir] = {folder}/tmp
php_admin_value[upload_tmp_dir] = {folder}/tmp
php_admin_value[session.save_path] = {folder}/sessions
php_admin_value[session.gc_probability] = 1
php_admin_value[session.gc_maxlifetime] = 14400
php_admin_value[upload_max_filesize] = 512M
php_admin_value[post_max_size] = 520M
php_admin_value[memory_limit] = 512M
php_admin_value[max_execution_time] = 1200
php_admin_value[max_input_time] = 1200
php_admin_value[max_input_vars] = 10000
php_admin_value[disable_functions] = exec,passthru,shell_exec,system,proc_open,popen,mail
php_admin_flag[allow_url_fopen] = off
php_admin_flag[display_errors] = off
"
    )
}

/// The folder stays root's, so that the customer cannot replace what is in it. The two inside belong to the account.
fn make_folders(account: &str) -> io::Result<()> {
    let make = |path: &Path, mode| match fs::DirBuilder::new().mode(mode).create(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        made => made.map(|()| true),
    };
    let own = folder(account);
    for path in [Path::new(FOLDER), &Path::new(FOLDER).join("tools"), &Path::new(FOLDER).join("accounts"), &own] {
        make(path, 0o755)?;
    }
    let Some(user) = crate::session::entry("/etc/passwd", account)? else { return Err(io::ErrorKind::NotFound.into()) };
    let id = |at: usize| user.get(at).and_then(|v| v.parse::<u32>().ok()).filter(|id| *id >= system::MIN_UID);
    let (Some(uid), Some(gid)) = (id(2), id(3)) else { return Err(io::Error::other("the account has no usable user")) };
    for name in ["tmp", "sessions"] {
        let path = own.join(name);
        if make(&path, 0o700)? {
            chown(&path, Some(uid), Some(gid))?;
        } else if fs::symlink_metadata(&path)?.uid() != uid {
            return Err(io::Error::other(format!("{} belongs to somebody else", path.display())));
        }
    }
    Ok(())
}

pub(super) fn start(account: &str, tool: Tool, socket: &str, remote: Option<(&Remote, &str)>) -> Result<String, Fault> {
    let settings = Path::new(here().phpmyadmin_conf);
    let installed = match tool {
        Tool::PhpMyAdmin => {
            Path::new(here().phpmyadmin).join("index.php").exists() && settings.parent().is_some_and(Path::is_dir)
        }
        Tool::Adminer => Path::new(ADMINER).exists(),
    };
    if !installed {
        return Fault::say("This server does not have the web tool for these databases.");
    }
    let setting = |name, default: &str| std::env::var(name).unwrap_or_else(|_| default.into());
    let web = setting("PANELKEEL_WEB_UID", "0").parse().map_err(io::Error::other)?;
    let server = setting("PANELKEEL_PG_SOCKET", "/run/postgresql") + ":" + &setting("PANELKEEL_PG_PORT", "5432");
    make_folders(account)?;
    let adminer = Path::new(FOLDER).join("tools/adminer.php");
    let mut files = vec![(adminer.as_path(), include_str!("../../tools/adminer.php"))];
    if tool == Tool::PhpMyAdmin {
        files.push((settings, include_str!("../../tools/phpmyadmin.php")));
    }
    let name = pool_name(account);
    if !sites::php_pool(&name, Some(&pool(account, web, socket, remote, &server)), &files, EXTENSIONS)? {
        return Fault::say("This server has no PHP, which the web tool needs.");
    }
    let listens = format!("/run/php/{name}.sock");
    // PHP opens it a moment after it was told about it.
    for _ in 0..50 {
        if Path::new(&listens).exists() {
            return Ok(listens);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Fault::say("PHP is not running, so the web tool cannot start.")
}

pub(super) fn remove(account: &str) -> io::Result<()> {
    sites::php_pool(&pool_name(account), None, &[], EXTENSIONS)?;
    match fs::remove_dir_all(folder(account)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}
