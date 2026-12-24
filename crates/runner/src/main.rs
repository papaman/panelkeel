use anyhow::{Context, bail};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Programs at the same time. The broker keeps each account far below this.
const MOST: usize = 64;

fn main() -> anyhow::Result<()> {
    panelkeel_log::init("runner");
    listen().inspect_err(|e| panelkeel_log::error!("stopped: {e:#}"))
}

fn listen() -> anyhow::Result<()> {
    if !rustix::process::geteuid().is_root() {
        bail!("the runner must run as root");
    }
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let socket =
        std::env::var_os("PANELKEEL_RUNNER_SOCKET").map_or(panelkeel_runner::DEFAULT_SOCKET.into(), PathBuf::from);
    if let Some(dir) = socket.parent() {
        fs::create_dir_all(dir)?;
    }
    if UnixStream::connect(&socket).is_ok() {
        bail!("another runner is already running");
    }
    let _ = fs::remove_file(&socket);
    let listener = UnixListener::bind(&socket).context("opening the socket")?;
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))?;
    panelkeel_log::info!("listening on {}", socket.display());
    let active = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        // The mode of the socket keeps others out already. The kernel's word counts.
        if !rustix::net::sockopt::socket_peercred(&stream).is_ok_and(|c| c.uid.is_root()) {
            panelkeel_log::warn!("a connection of another user than root was refused");
            continue;
        }
        if active.fetch_add(1, Ordering::SeqCst) >= MOST {
            active.fetch_sub(1, Ordering::SeqCst);
            panelkeel_log::warn!("too many programs at once");
            continue;
        }
        let active = active.clone();
        std::thread::spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                stream.set_read_timeout(Some(Duration::from_secs(10)))?;
                stream.set_write_timeout(Some(Duration::from_secs(10)))?;
                panelkeel_runner::serve(&stream)
            }));
            if let Ok(Err(e)) = result {
                panelkeel_log::warn!("a request failed: {}", e.kind());
            }
            active.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}
