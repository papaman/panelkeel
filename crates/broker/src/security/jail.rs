//! Which shell an account gets.

use crate::{Caller, Inner, internal, system};
use panelkeel_proto::Failure;
use panelkeel_proto::profile::Role;
use panelkeel_proto::security::{Reply, Shell};

pub(crate) use panelkeel_proto::security::RESTRICTED_SHELL as RESTRICTED;

const FULL: &str = "/bin/bash";
const NONE: &str = "/usr/sbin/nologin";

pub(crate) fn path(shell: Shell) -> &'static str {
    match shell {
        Shell::None => NONE,
        Shell::Restricted => RESTRICTED,
        Shell::Full => FULL,
    }
}

/// `allowed` is the limit of the package or account.
pub(crate) fn kind<S>(inner: &Inner<S>, user: &str, allowed: bool) -> Shell {
    let demo = inner.store.state.account_part.demos.contains(user);
    // Without file storage nobody works on files here, also not over SSH.
    let files = inner.store.state.profile.on(Role::Files);
    match (allowed && files && !demo, inner.store.state.security.full_shells.contains(user)) {
        (false, _) => Shell::None,
        (true, true) => Shell::Full,
        (true, false) => Shell::Restricted,
    }
}

/// The program that the account signs in to, if its limits allow a shell.
pub(crate) fn shell<S>(inner: &Inner<S>, user: &str, allowed: bool) -> &'static str {
    path(kind(inner, user, allowed))
}

/// What the account has now.
pub(crate) fn of<S: system::System>(inner: &Inner<S>, user: &str) -> Result<Shell, Failure> {
    Ok(kind(inner, user, inner.account(user)?.limits.shell))
}

pub(crate) fn is_full<S: system::System>(inner: &Inner<S>, user: &str) -> bool {
    inner.account(user).is_ok_and(|a| kind(inner, user, a.limits.shell) == Shell::Full)
}

pub(super) fn run<S: system::System>(
    inner: &mut Inner<S>,
    caller: &Caller,
    user: &str,
    set: Option<Shell>,
) -> Result<Reply, Failure> {
    let (before, suspended) = {
        let a = inner.account(user);
        // Strangers learn nothing about which accounts exist.
        caller.may_use(user)?;
        let a = a?;
        (a.limits.shell, a.suspension.is_some())
    };
    let Some(wanted) = set else { return Ok(Reply::Shell(kind(inner, user, before))) };
    // A full shell sees what every program on the server can see.
    caller.need(if wanted == Shell::Full { "all" } else { "allow-shell" })?;
    let old = kind(inner, user, before);
    let save = |inner: &mut Inner<S>, shell: Shell| {
        let user = user.to_owned();
        inner.save(|s| {
            if let Some(a) = s.accounts.get_mut(&user) {
                a.limits.shell = shell != Shell::None;
            }
            if shell == Shell::Full {
                s.security.full_shells.insert(user);
            } else {
                s.security.full_shells.remove(&user);
            }
        })
    };
    // A suspended account keeps its closed shell until the suspension ends, and a demo account until it is none.
    let suspended = suspended || inner.store.state.account_part.demos.contains(user);
    if !suspended {
        inner.system.set_shell(user, path(wanted)).map_err(internal("change the shell"))?;
    }
    if let Err(e) = save(inner, wanted) {
        if !suspended {
            let _ = inner.system.set_shell(user, path(old));
        }
        return Err(e);
    }
    Ok(Reply::Shell(wanted))
}
