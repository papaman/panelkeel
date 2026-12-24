//! Runs one API function for a customer's command. The broker starts it as a
//! user without rights, and it can only ask the broker for operations. So
//! what a customer sends is taken apart here, not by root.

use anyhow::Context;
use panelkeel_api::Params;
use panelkeel_proto::customer::{Refusal, Start, Step};
use panelkeel_proto::{Auth, Broker, MAX_MESSAGE, Outcome, Request, next_message, write_message};
use panelkeel_uapi::{Response, api2, dispatch};
use rustix::process::{DumpableBehavior, Resource, Rlimit, set_dumpable_behavior, setrlimit};
use rustix::thread::set_no_new_privs;
use std::cell::RefCell;
use std::io::{self, BufReader};
use std::os::unix::net::UnixStream;

/// The broker, at the other end of standard input.
struct Pair(RefCell<BufReader<UnixStream>>);

impl Broker for Pair {
    /// The sign-in is left out: the broker knows for whom it started this program.
    fn call(&self, request: Request) -> io::Result<Outcome> {
        let mut pair = self.0.borrow_mut();
        write_message(pair.get_ref(), &Step::Run(Box::new(request.op)))?;
        next_message(&mut *pair, 64 * MAX_MESSAGE)
    }
}

/// Before the first byte of the customer is read.
fn give_up_rights() -> io::Result<()> {
    // Several of these run as the same user, and must not look into each other.
    set_dumpable_behavior(DumpableBehavior::NotDumpable)?;
    set_no_new_privs(true)?;
    let limits = [
        (Resource::As, 512 << 20),
        (Resource::Cpu, 60),
        (Resource::Nofile, 16),
        (Resource::Fsize, 0),
        (Resource::Core, 0),
    ];
    for (resource, limit) in limits {
        setrlimit(resource, Rlimit { current: Some(limit), maximum: Some(limit) })?;
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    give_up_rights().context("giving up rights")?;
    let pair = rustix::io::dup(rustix::stdio::stdin()).context("this program is started by the broker only")?;
    let mut pair = BufReader::new(UnixStream::from(pair));
    let Start { user, function: f } = next_message(&mut pair, MAX_MESSAGE)?;
    let broker = Pair(RefCell::new(pair));
    let run = if f.older { api2::dispatch } else { dispatch };
    let answer = match run(&f.module, &f.function, &user, &Params::new(f.params), &|| Auth::LocalUser, &broker) {
        Response::Answer(answer) => Ok(answer),
        Response::AccessDenied => Err(Refusal::AccessDenied),
    };
    let pair = broker.0.into_inner().into_inner();
    write_message(&pair, &Step::Done)?;
    write_message(&pair, &answer)?;
    Ok(())
}
