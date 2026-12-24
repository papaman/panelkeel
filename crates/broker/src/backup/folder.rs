//! The mail folder of an account on its way between two servers: as one stream,
//! read and written by the account's own user, and compared at both ends.

use super::Remote;
use super::archive::{Reader, Writer};
use super::remote::carry;
use super::transfer::{self, Measured};
use super::{pack, problem, reason, tools};
use crate::mail::Owner;
use crate::{Panel, system};
use panelkeel_proto::Failure;
use panelkeel_proto::backup::Action;
use panelkeel_proto::nodes::Receipt;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

const FOLDER: &str = "mail";
/// Everything but what Dovecot holds only while it works.
const LEFT_OUT: &[&str] = &["*.lock", "*/tmp/*"];

/// Hashes what is read.
struct Watched<R> {
    from: R,
    hash: Sha256,
    bytes: u64,
}

impl<R: Read> Read for Watched<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        let n = self.from.read(to)?;
        self.hash.update(&to[..n]);
        self.bytes += n as u64;
        Ok(n)
    }
}

fn receipt(bytes: u64, hash: Sha256) -> Receipt {
    Receipt { ended: true, bytes, sha256: transfer::hex(hash), ..Receipt::default() }
}

/// Writes the folder into the pipe. If the original is deleted later, `whole` must be true: then a
/// file that cannot be read ends it. In a mailbox that is in use, programs move files all the time.
pub(crate) fn send(
    tools: &dyn tools::Tools,
    owner: &Owner,
    seconds: u64,
    to: File,
    whole: bool,
) -> Result<Receipt, Failure> {
    let to = Measured { to: io::BufWriter::with_capacity(1 << 16, to), hash: Sha256::new(), bytes: 0 };
    let mut to = Writer::new(pack::Sink::new(to, true), "");
    let exclude: Vec<String> = LEFT_OUT.iter().map(|e| (*e).into()).collect();
    let read = tools::read_home(tools, owner, seconds, Path::new(FOLDER), &exclude, |e, from| to.put(&e, from));
    let left_out = read.map_err(problem("read the mail folder"))?;
    if let Some(first) = left_out.first().filter(|_| whole) {
        return crate::reject(format!("{} files in the mail folder cannot be read, such as {first}", left_out.len()));
    }
    let to = to.finish().and_then(|sink| sink.finish()).map_err(problem("send the mail folder"))?;
    let (bytes, hash, mut to) = (to.bytes, to.hash, to.to);
    to.flush().map_err(problem("send the mail folder"))?;
    Ok(Receipt { left_out: left_out.len() as u64, ..receipt(bytes, hash) })
}

/// A stream whose hash is known at the end, beside the program that reads it.
struct Shared<R>(Arc<Mutex<Watched<R>>>);

impl<R: Read> Shared<R> {
    fn new(from: R) -> Self {
        Self(Arc::new(Mutex::new(Watched { from, hash: Sha256::new(), bytes: 0 })))
    }

    /// Reads what is left, so that both sides count the same.
    fn finish(mut self) -> io::Result<Receipt> {
        io::copy(&mut self, &mut io::sink())?;
        let mut all = self.0.lock().unwrap_or_else(|e| e.into_inner());
        Ok(receipt(all.bytes, std::mem::take(&mut all.hash)))
    }
}

impl<R> Clone for Shared<R> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<R: Read> Read for Shared<R> {
    fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).read(to)
    }
}

/// Passes each entry on, with its path below the mail folder.
fn read(
    from: impl Read + Send + 'static,
    mut take: impl FnMut(super::archive::Entry, &mut dyn Read) -> io::Result<()>,
) -> Result<Receipt, Failure> {
    let what = "read what the other server sent";
    let shared = Shared::new(from);
    let mut content = Reader::new(super::archive::open(shared.clone()).map_err(problem(what))?);
    while let Some(entry) = content.next_entry().map_err(problem(what))? {
        take(below(entry).map_err(problem(what))?, &mut content).map_err(problem("keep the mail"))?;
    }
    content.finish().map_err(problem(what))?;
    shared.finish().map_err(problem(what))
}

/// The other server names files from its mail folder on. Nothing may lead out of ours.
fn below(mut entry: super::archive::Entry) -> io::Result<super::archive::Entry> {
    let Some(path) = super::archive::clean(&entry.path) else {
        return Err(io::Error::other("a path leaves the mail folder"));
    };
    entry.path = Path::new(FOLDER).join(path);
    entry.for_home().map_err(io::Error::other)
}

/// Puts what comes through the pipe in the folder. Nothing may be left out.
pub(crate) fn take(
    tools: &dyn tools::Tools,
    owner: &Owner,
    seconds: u64,
    from: impl Read + Send + 'static,
) -> Result<Receipt, Failure> {
    let what = "read what the other server sent";
    let shared = Shared::new(from);
    let mut content = Reader::new(super::archive::open(shared.clone()).map_err(problem(what))?);
    let done = tools::unpack_home(tools, owner, seconds, &mut content, &Default::default(), true, |entry| {
        below(entry).map(|e| Some(Ok(e)))
    });
    let (_, left_out) = done.map_err(problem("write the mail folder"))?;
    if let Some(first) = left_out.first() {
        return crate::reject(format!("{} files could not be written: {first}", left_out.len()));
    }
    content.finish().map_err(problem(what))?;
    shared.finish().map_err(problem(what))
}

fn pipe() -> Result<(File, File), Failure> {
    let (from, to) = io::pipe().map_err(problem("open a pipe"))?;
    Ok((File::from(OwnedFd::from(from)), File::from(OwnedFd::from(to))))
}

impl Remote {
    /// Sends the folder of an account to an address of the other server.
    pub(crate) fn put_folder<S: system::System>(
        &self,
        panel: &Panel<S>,
        owner: &Owner,
        seconds: u64,
        path: String,
    ) -> Result<Receipt, Failure> {
        let tools = panel.lock().system.backup_tools();
        let (from, to) = pipe()?;
        std::thread::scope(|s| {
            let sent = s.spawn(move || send(&*tools, owner, seconds, to, true));
            let carried = carry(panel, &self.place(), Action::Put { path, size: 0 }, Some(from), seconds, false);
            let sent = sent.join().unwrap_or_else(|_| crate::reject("The server made a mistake."));
            // A broken connection also breaks the pipe, and says more.
            carried.map_err(|e| Failure::Rejected(format!("The mail could not be sent: {}", reason(&e))))?;
            sent
        })
    }

    /// Fetches the folder of an account from an address of the other server.
    pub(crate) fn get_folder<S: system::System>(
        &self,
        panel: &Panel<S>,
        owner: &Owner,
        seconds: u64,
        path: String,
    ) -> Result<Receipt, Failure> {
        let tools = panel.lock().system.backup_tools();
        let (from, mut to) = pipe()?;
        std::thread::scope(|s| {
            let taken = s.spawn(move || take(&*tools, owner, seconds, from));
            let action = Action::Get { path };
            let fetched = self.fetch(panel, action, seconds, &AtomicBool::new(false), |piece| to.write_all(piece));
            drop(to);
            let taken = taken.join().unwrap_or_else(|_| crate::reject("The server made a mistake."));
            fetched?;
            taken
        })
    }

    /// The same for an archive, which gets the entries one by one.
    pub(crate) fn read_folder<S: system::System>(
        &self,
        panel: &Panel<S>,
        seconds: u64,
        path: String,
        take: impl FnMut(super::archive::Entry, &mut dyn Read) -> io::Result<()>,
    ) -> Result<Receipt, Failure> {
        let (from, mut to) = pipe()?;
        std::thread::scope(|s| {
            let fetched = s.spawn(move || {
                let action = Action::Get { path };
                self.fetch(panel, action, seconds, &AtomicBool::new(false), |piece| to.write_all(piece))
            });
            let taken = read(from, take);
            fetched.join().unwrap_or_else(|_| crate::reject("The server made a mistake."))?;
            taken
        })
    }
}
