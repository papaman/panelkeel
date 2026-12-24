mod customers;

use anyhow::{Context, bail};
use customers::Customers;
use panelkeel_broker::{Panel, files::is_transfer, record::Record, store::Store, system::Linux};
use panelkeel_log::Limiter;
use panelkeel_proto::{Failure, Outcome, Request, read_request, write_message, write_with_file};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// Open connections, together and per user id.
const WEB_LIMITS: (usize, usize) = (128, 128);
/// Low, because every customer can open these. A command that finds them taken waits.
const USER_LIMITS: (usize, usize) = (32, 2);

const FTP_LIMITS: (usize, usize) = (64, 64);

/// How many mail folders move at once, in each direction. The transport carries six things at a time.
const MAIL_LANES: usize = 2;

/// Seconds. Also how long websites can go on after their traffic is used up.
const COUNT_EVERY: &str = "300";

/// The file holds the rest of some answers.
type Answer = (Outcome, Option<File>);

/// Notes about damaged messages, per user and minute.
static STRANGERS: LazyLock<Limiter> = LazyLock::new(|| Limiter::new(10));

fn env(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

fn main() -> anyhow::Result<()> {
    panelkeel_log::init("broker");
    run().inspect_err(|e| panelkeel_log::error!("stopped: {e:#}"))
}

fn run() -> anyhow::Result<()> {
    if !rustix::process::geteuid().is_root() {
        bail!("the broker must run as root");
    }
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let socket = PathBuf::from(env("PANELKEEL_SOCKET", panelkeel_proto::DEFAULT_SOCKET));
    let user_socket =
        std::env::var_os("PANELKEEL_USER_SOCKET").map_or(socket.with_file_name("user.sock"), PathBuf::from);
    let state = PathBuf::from(env("PANELKEEL_STATE", "/var/lib/panelkeel/state.json"));
    // The unprivileged user that the web service runs as.
    let web_uid: u32 = env("PANELKEEL_WEB_UID", "0").parse().context("PANELKEEL_WEB_UID")?;

    if let Some(dir) = state.parent() {
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    }
    let store = Store::open(&state, &env("PANELKEEL_SHARED_IP", "127.0.0.1")).context("opening the state file")?;
    let runner = panelkeel_runner::Service(env("PANELKEEL_RUNNER_SOCKET", panelkeel_runner::DEFAULT_SOCKET).into());
    let panel = Arc::new(Panel::new(store, Linux).with_runner(runner));

    // Before anybody can ask for something.
    panel.finish_renaming();
    panel.publish_resellers();
    panel.write_notices();
    panel.settle_mail_moves();
    // Before the first check of the services, which would start what the profile leaves out.
    panel.settle_profile();
    let for_profile = panel.clone();
    std::thread::spawn(move || {
        loop {
            for_profile.activate_next(Duration::from_secs(60));
        }
    });

    for _ in 0..MAIL_LANES {
        let (kept, away) = (panel.clone(), panel.clone());
        std::thread::spawn(move || {
            loop {
                kept.next_mail_folder(Duration::from_secs(60));
            }
        });
        std::thread::spawn(move || {
            loop {
                away.next_mail_move(Duration::from_secs(60));
            }
        });
    }
    let for_keepers = panel.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(60));
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| for_keepers.follow_keepers())).is_err() {
                panelkeel_log::error!("the servers that keep mail could not be followed");
            }
        }
    });

    let web = listen(&socket, web_uid, 0o600)?;
    // The user of the program that requests certificates. It gets its own
    // socket, where only its own operations are accepted.
    let autossl = other_user("PANELKEEL_AUTOSSL_UID", web_uid)?;
    if let Some(uid) = autossl {
        let path = PathBuf::from(env("PANELKEEL_AUTOSSL_SOCKET", panelkeel_proto::ssl::AUTOSSL_SOCKET));
        let (listener, panel) = (listen(&path, uid, 0o600)?, panel.clone());
        std::thread::spawn(move || {
            let agent = panel.clone();
            accept(
                &listener,
                WEB_LIMITS,
                move |p| p == uid,
                move |stream, uid| serve(&agent, |request, _| Ok((agent.handle_agent(request), None)), stream, uid),
                |_| (),
            );
        });
    }
    // The same for the program that carries backups to other servers.
    let transport = other_user("PANELKEEL_TRANSPORT_UID", web_uid)?;
    if transport.is_some() && transport == autossl {
        bail!("PANELKEEL_TRANSPORT_UID must be a user of its own");
    }
    if let Some(uid) = transport {
        let path = PathBuf::from(env("PANELKEEL_TRANSPORT_SOCKET", panelkeel_proto::backup::TRANSPORT_SOCKET));
        let (listener, panel) = (listen(&path, uid, 0o600)?, panel.clone());
        std::thread::spawn(move || {
            let agent = panel.clone();
            accept(
                &listener,
                WEB_LIMITS,
                move |p| p == uid,
                move |stream, uid| serve(&agent, |request, _| Ok(agent.handle_transport(request)), stream, uid),
                |_| (),
            );
        });
    }
    // The user of the program that asks about sign-ins over SSH and to mailboxes.
    let guard = other_user("PANELKEEL_GUARD_UID", web_uid)?;
    if let Some(uid) = guard {
        let path = PathBuf::from(env("PANELKEEL_GUARD_SOCKET", panelkeel_proto::security::GUARD_SOCKET));
        let (listener, panel) = (listen(&path, uid, 0o600)?, panel.clone());
        std::thread::spawn(move || {
            let guard = panel.clone();
            accept(
                &listener,
                WEB_LIMITS,
                move |p| p == uid || p == 0,
                move |stream, uid| serve(&guard, |request, _| Ok((guard.handle_guard(request), None)), stream, uid),
                |_| (),
            );
        });
    }
    // Any local user may connect here, and can act only as the account they run as.
    let customers = Customers::new(
        env("PANELKEEL_FUNCTION_UID", "65534").parse().context("PANELKEEL_FUNCTION_UID")?,
        &autossl.into_iter().chain(guard).chain(transport).collect::<Vec<_>>(),
    )?;
    let users = listen(&user_socket, 0, 0o666)?;
    let for_users = panel.clone();
    std::thread::spawn(move || {
        accept(
            &users,
            USER_LIMITS,
            |_| true,
            move |stream, uid| customers.serve(&for_users, stream, uid),
            customers::busy,
        );
    });
    // Only the FTP server, which is still root when it asks about a login.
    let ftp = listen(&socket.with_file_name("ftp.sock"), 0, 0o600)?;
    let for_ftp = panel.clone();
    std::thread::spawn(move || {
        accept(&ftp, FTP_LIMITS, |uid| uid == 0, move |stream, _| for_ftp.answer_ftp(stream), |_| ());
    });
    panel.publish_all_mail();
    panel.refresh_mail_server();
    panel.start_backups();
    // Beside the service, because it can take a while after an update.
    let for_websites = panel.clone();
    std::thread::spawn(move || {
        let _start = panelkeel_log::enter(panelkeel_log::Context::new("start of the broker"));
        for_websites.apply_disk_limits();
        for_websites.keep_php_default();
        for_websites.keep_web_server();
        for_websites.refresh_websites();
        for_websites.refresh_security();
    });
    let pause = env("PANELKEEL_COUNT_SECONDS", COUNT_EVERY).parse().context("PANELKEEL_COUNT_SECONDS")?;
    let counter = panel.clone();
    std::thread::spawn(move || {
        loop {
            {
                let _count = panelkeel_log::enter(panelkeel_log::Context::new("counting of visits"));
                counter.count_visits();
            }
            std::thread::sleep(Duration::from_secs(pause));
        }
    });
    let watching = panel.clone();
    // For tests, which cannot wait as long as the shortest interval that people may set.
    let every = match env("PANELKEEL_CHECK_SECONDS", "").as_str() {
        "" => None,
        seconds => Some(Duration::from_secs(seconds.parse().context("PANELKEEL_CHECK_SECONDS")?)),
    };
    std::thread::spawn(move || {
        let mut last = Instant::now();
        loop {
            // In short steps, so that a new interval counts at once.
            std::thread::sleep(Duration::from_secs(5).min(every.unwrap_or(Duration::MAX)));
            if last.elapsed() < every.unwrap_or_else(|| watching.check_interval()) {
                continue;
            }
            let _round = panelkeel_log::enter(panelkeel_log::Context::new("check of the server"));
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| watching.check_server())).is_err() {
                panelkeel_log::error!("a check of the server failed");
            }
            last = Instant::now();
        }
    });
    let for_queue = panel.clone();
    std::thread::spawn(move || {
        loop {
            {
                let _queue = panelkeel_log::enter(panelkeel_log::Context::new("waiting certificates"));
                for_queue.install_waiting();
            }
            std::thread::sleep(Duration::from_secs(5));
        }
    });
    let following = panel.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(60));
            let _round = panelkeel_log::enter(panelkeel_log::Context::new("lists of others"));
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| following.follow_others())).is_err() {
                panelkeel_log::error!("the lists of others could not be followed");
            }
        }
    });
    let scanning = panel.clone();
    std::thread::spawn(move || {
        let mut last = String::new();
        loop {
            let _round = panelkeel_log::enter(panelkeel_log::Context::new("scan for viruses"));
            let round = std::panic::AssertUnwindSafe(|| scanning.scan_files(&mut last));
            let busy = std::panic::catch_unwind(round).unwrap_or_else(|_| {
                panelkeel_log::error!("a scan for viruses failed");
                false
            });
            std::thread::sleep(Duration::from_millis(if busy { 50 } else { 1000 }));
        }
    });
    let for_partners = panel.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(60));
            for_partners.follow_dns_partners();
            for_partners.finish_renaming();
        }
    });
    // For tests, which cannot wait as long as the shortest interval that people may set.
    let between = match env("PANELKEEL_WEBAPP_SECONDS", "").as_str() {
        "" => None,
        seconds => Some(Duration::from_secs(seconds.parse().context("PANELKEEL_WEBAPP_SECONDS")?)),
    };
    let doctor = panel.clone();
    std::thread::spawn(move || {
        let mut last = Instant::now();
        loop {
            std::thread::sleep(Duration::from_secs(5).min(between.unwrap_or(Duration::MAX)));
            if last.elapsed() < between.unwrap_or_else(|| doctor.web_check_interval()) {
                continue;
            }
            let _round = panelkeel_log::enter(panelkeel_log::Context::new("check of the web applications"));
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| doctor.check_web_apps())).is_err() {
                panelkeel_log::error!("a check of the web applications failed");
            }
            last = Instant::now();
        }
    });
    let for_archives = panel.clone();
    let pause = env("PANELKEEL_ARCHIVE_SECONDS", "3600").parse().context("PANELKEEL_ARCHIVE_SECONDS")?;
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(pause));
            for_archives.clean_archives();
        }
    });
    let cleaner = panel.clone();
    let pause = env("PANELKEEL_TRASH_SECONDS", "86400").parse().context("PANELKEEL_TRASH_SECONDS")?;
    std::thread::spawn(move || {
        loop {
            // Also soon after a start, because the panel can be started again every day.
            std::thread::sleep(Duration::from_secs(600.min(pause)));
            let _round = panelkeel_log::enter(panelkeel_log::Context::new("emptying of the trash"));
            cleaner.empty_old_trash();
            std::thread::sleep(Duration::from_secs(pause));
        }
    });
    let watching_mail = panel.clone();
    let pause = env("PANELKEEL_SENDERS_SECONDS", "600").parse().context("PANELKEEL_SENDERS_SECONDS")?;
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(pause));
            let _round = panelkeel_log::enter(panelkeel_log::Context::new("check of who sends mail"));
            let round = std::panic::AssertUnwindSafe(|| watching_mail.watch_senders());
            if std::panic::catch_unwind(round).is_err() {
                panelkeel_log::error!("the check of who sends mail failed");
            }
        }
    });
    let for_software = panel.clone();
    std::thread::spawn(move || {
        loop {
            let busy = {
                let _turn = panelkeel_log::enter(panelkeel_log::Context::new("programs of the server"));
                for_software.tend_software()
            };
            std::thread::sleep(Duration::from_secs(if busy { 1 } else { 15 }));
        }
    });
    // Nobody waits for the end of a job, so the broker looks for it.
    let for_apps = panel.clone();
    std::thread::spawn(move || {
        let start = std::time::Instant::now();
        loop {
            // The service for apps starts together with the broker, after an update or a restart of the
            // server. If it is a moment later, customers' apps should not have to wait for the slow turn.
            let busy = for_apps.tend_apps() || start.elapsed() < Duration::from_secs(20);
            for_apps.tend_lists();
            std::thread::sleep(Duration::from_secs(if busy { 2 } else { 15 }));
        }
    });
    let for_people = panel.clone();
    std::thread::spawn(move || {
        loop {
            for_people.end_expired_users();
            std::thread::sleep(Duration::from_secs(30));
        }
    });
    accept(
        &web,
        WEB_LIMITS,
        |uid| uid == 0 || uid == web_uid,
        move |stream, uid| {
            let handle = |request: Request, uid| match is_transfer(&request.op) {
                true => panel.transfer(request, uid == 0, stream).map(|outcome| (outcome, None)),
                false => Ok(panel.handle_with_file(request, uid == 0)),
            };
            serve(&panel, handle, stream, uid)
        },
        |_| (),
    );
    Ok(())
}

/// The user of one of the panel's other programs, if it is set up.
fn other_user(name: &str, web_uid: u32) -> anyhow::Result<Option<u32>> {
    let uid = match env(name, "").as_str() {
        "" => return Ok(None),
        uid => uid.parse::<u32>().with_context(|| name.to_owned())?,
    };
    if uid == 0 || uid == web_uid {
        bail!("{name} must be a user of its own");
    }
    Ok(Some(uid))
}

fn listen(path: &Path, owner: u32, mode: u32) -> anyhow::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    if UnixStream::connect(path).is_ok() {
        bail!("another broker is already running");
    }
    let _ = fs::remove_file(path);
    let listener = UnixListener::bind(path).context("opening the socket")?;
    chown(path, Some(owner), Some(0))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    panelkeel_log::info!("listening on {}", path.display());
    Ok(listener)
}

fn accept(
    listener: &UnixListener,
    (most, most_per_user): (usize, usize),
    allowed: impl Fn(u32) -> bool,
    serve: impl Fn(&UnixStream, u32) -> io::Result<()> + Send + Sync + 'static,
    refuse: impl Fn(&UnixStream),
) {
    let serve = Arc::new(serve);
    let active = Arc::new(Mutex::new(HashMap::<u32, usize>::new()));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let uid = match rustix::net::sockopt::socket_peercred(&stream) {
            Ok(c) => c.uid.as_raw(),
            Err(_) => continue,
        };
        {
            let mut active = active.lock().unwrap_or_else(|e| e.into_inner());
            let mine = active.get(&uid).copied().unwrap_or(0);
            if !allowed(uid) || mine >= most_per_user || active.values().sum::<usize>() >= most {
                if STRANGERS.allows(&format!("uid {uid}")) {
                    panelkeel_log::warn!("connection of uid {uid} refused: not allowed, or too many at once");
                }
                refuse(&stream);
                continue;
            }
            active.insert(uid, mine + 1);
        }
        let (serve, active) = (serve.clone(), active.clone());
        std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                stream.set_read_timeout(Some(Duration::from_secs(10)))?;
                stream.set_write_timeout(Some(Duration::from_secs(10)))?;
                serve(&stream, uid)
            }));
            if let Ok(Err(e)) = result {
                // Without the text, which can quote the message and so a password.
                if STRANGERS.allows(&format!("uid {uid}")) {
                    panelkeel_log::warn!("connection of uid {uid}: {}", e.kind());
                }
            }
            let mut active = active.lock().unwrap_or_else(|e| e.into_inner());
            match active.get_mut(&uid) {
                Some(n) if *n > 1 => *n -= 1,
                _ => {
                    active.remove(&uid);
                }
            }
        });
    }
}

/// For peers that are programs of the panel, which may name their requests.
fn serve(
    panel: &Panel<Linux>,
    handle: impl Fn(Request, u32) -> io::Result<Answer>,
    stream: &UnixStream,
    uid: u32,
) -> io::Result<()> {
    let (request, name) = read_request(stream)?;
    let record = Record::begin(panel, &request, uid, name);
    let answer = handle(request, uid);
    let ended = Err(Failure::Rejected("the connection ended".into()));
    record.end(answer.as_ref().map_or(&ended, |(outcome, _)| outcome));
    match answer? {
        (outcome, Some(file)) => write_with_file(stream, &outcome, &file),
        (outcome, None) => write_message(stream, &outcome),
    }
}
