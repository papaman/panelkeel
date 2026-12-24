//! Stands between Apache and the PHP of the accounts.
//!
//! Apache serves every website as one system user, and a customer's .htaccess
//! can name any socket that this user may open. So it may open only this
//! program's. The program sends each request to the PHP of the account whose
//! website is asked, which only the website's own configuration can say.

mod params;

use anyhow::Context;
use panelkeel_log::Limiter;
use std::io;
use std::os::unix::net::UnixListener as Listener;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::io::{AsyncWriteExt, BufReader, copy_buf};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// More than Apache opens at once with the distributions' settings.
const MOST_AT_ONCE: usize = 4096;
const PATIENCE: Duration = Duration::from_secs(30);
/// How long the PHP of a website may be away while it changes its version or its settings.
const CHANGEOVER: Duration = Duration::from_secs(3);

static NOTES: LazyLock<Limiter> = LazyLock::new(|| Limiter::new(20));

fn main() -> anyhow::Result<()> {
    panelkeel_log::init("panelkeel-gate");
    // systemd passes the socket as standard input. A path is for tests.
    let listener = match std::env::args_os().nth(1) {
        Some(path) => Listener::bind(path)?,
        None => rustix::io::dup(rustix::stdio::stdin())?.into(),
    };
    listener.set_nonblocking(true).context("standard input must be a listening socket")?;
    let sockets = PathBuf::from(std::env::var_os("PANELKEEL_PHP_SOCKETS").unwrap_or("/run/php".into()));
    tokio::runtime::Builder::new_multi_thread().enable_all().build()?.block_on(serve(listener, sockets))
}

async fn serve(listener: Listener, sockets: PathBuf) -> anyhow::Result<()> {
    let listener = UnixListener::from_std(listener)?;
    let room = Arc::new(Semaphore::new(MOST_AT_ONCE));
    let sockets: Arc<PathBuf> = sockets.into();
    loop {
        let permit = room.clone().acquire_owned().await?;
        let stream = match listener.accept().await {
            Ok((stream, _)) => stream,
            Err(e) => {
                panelkeel_log::error!("no connection: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let sockets = sockets.clone();
        tokio::spawn(async move {
            // Apache answers with an error when the connection ends early.
            if let Err((pool, e)) = pass(stream, &sockets).await
                && NOTES.allows(&pool)
            {
                panelkeel_log::warn!("a request for the PHP pool “{pool}” was not passed on: {e}");
            }
            drop(permit);
        });
    }
}

async fn pass(apache: UnixStream, sockets: &std::path::Path) -> Result<(), (String, io::Error)> {
    let (from_apache, mut to_apache) = apache.into_split();
    let mut from_apache = BufReader::new(from_apache);
    let unknown = |e| ("?".to_owned(), e);
    let slow = |_| io::Error::from(io::ErrorKind::TimedOut);
    let beginning = timeout(PATIENCE, params::read(&mut from_apache)).await.map_err(slow).flatten().map_err(unknown)?;
    let pool = beginning.pool;
    let connect = async {
        let mut php = reach(&sockets.join(format!("panelkeel-{pool}.sock"))).await?;
        php.write_all(&beginning.bytes).await?;
        Ok(php)
    };
    let php = timeout(PATIENCE, connect).await.map_err(slow).flatten().map_err(|e| (pool, e))?;
    let (from_php, mut to_php) = php.into_split();
    let body = async {
        // PHP may answer without reading all of it. That must not cut off the answer.
        let _ = copy_buf(&mut from_apache, &mut to_php).await;
        let _ = to_php.shutdown().await;
        std::future::pending::<()>().await;
    };
    let mut from_php = BufReader::new(from_php);
    tokio::select! {
        // A visitor who leaves is not worth a note.
        _ = copy_buf(&mut from_php, &mut to_apache) => (),
        () = body => (),
    }
    // Apache may still be sending. If its connection ended now, it would drop
    // the answer and report a fault, so the rest is read and thrown away.
    let _ = to_apache.shutdown().await;
    let _ = timeout(PATIENCE, copy_buf(&mut from_apache, &mut tokio::io::sink())).await;
    Ok(())
}

async fn reach(socket: &std::path::Path) -> io::Result<UnixStream> {
    let until = tokio::time::Instant::now() + CHANGEOVER;
    loop {
        match UnixStream::connect(socket).await {
            Err(e)
                if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused)
                    && tokio::time::Instant::now() < until =>
            {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            other => return other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn php_may_be_away_for_a_moment() {
        let path = std::env::temp_dir().join(format!("panelkeel-gate-away-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        // A socket that nobody listens on any more, then none, then the new one.
        drop(UnixListener::bind(&path).unwrap());
        let visitor = tokio::spawn({
            let path = path.clone();
            async move { reach(&path).await.is_ok() }
        });
        tokio::time::sleep(Duration::from_millis(120)).await;
        std::fs::remove_file(&path).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        let _php = UnixListener::bind(&path).unwrap();
        assert!(visitor.await.unwrap());
        std::fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn an_answer_arrives_even_if_php_does_not_wait_for_the_body() {
        let dir = std::env::temp_dir().join(format!("panelkeel-gate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("panelkeel-bob.sock");
        let php = UnixListener::bind(&path).unwrap();
        let (mut apache, ours) = UnixStream::pair().unwrap();
        let passed = tokio::spawn({
            let dir = dir.clone();
            async move { pass(ours, &dir).await }
        });
        let params = [&[14, 3][..], b"PANELKEEL_POOLbob"].concat();
        let begin = [1, 1, 0, 1, 0, 8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        let head = [&begin[..], &[1, 4, 0, 1, 0, 19, 0, 0], &params, &[1, 4, 0, 1, 0, 0, 0, 0]].concat();
        apache.write_all(&head).await.unwrap();
        let (mut worker, _) = php.accept().await.unwrap();
        let mut beginning = [0; 24];
        worker.read_exact(&mut beginning).await.unwrap();
        worker.write_all(b"the answer").await.unwrap();
        drop(worker);
        let mut answer = Vec::new();
        apache.read_to_end(&mut answer).await.unwrap();
        // Apache sends the end of the body after that, and must not find a closed connection.
        apache.write_all(&[1, 5, 0, 1, 0, 0, 0, 0]).await.unwrap();
        assert_eq!(answer, b"the answer");
        assert!(!passed.is_finished());
        drop(apache);
        passed.await.unwrap().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
