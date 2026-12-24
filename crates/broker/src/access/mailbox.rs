//! What the owner of a mailbox may do from webmail. For the parts, such a
//! caller is the account that has the mailbox, so nothing is open unless this
//! file says so, and only for the own address. Answers about the whole
//! account are cut down where they are made.

use crate::{Caller, reject};
use panelkeel_proto::mail::{Action, Change, SpamChange, Target};
use panelkeel_proto::security::{Op as Security, StrengthOp};
use panelkeel_proto::session::Op as Session;
use panelkeel_proto::{
    Failure, Op, calendars::Op as Calendars, delivery::Op as Delivery, external::Op as External, features, hooks,
    lists::Op as Lists, mail::Op as Mail, mailbox::Op as Own, protection::Op as Protection,
};

pub(crate) fn check(caller: &Caller, op: &Op) -> Result<(), Failure> {
    let Some(login) = &caller.mailbox else { return Ok(()) };
    if allows(login, op) {
        return Ok(());
    }
    reject("This is not possible in webmail. Whoever manages the hosting account can do it there.")
}

/// Whether both have their mailboxes at one domain.
pub(crate) fn same_domain(login: &str, other: &str) -> bool {
    let domain = |a: &str| a.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase());
    domain(login).is_some_and(|d| domain(other) == Some(d))
}

fn allows(login: &str, op: &Op) -> bool {
    let own = |address: &str| address.eq_ignore_ascii_case(login);
    let mine = |address: &Option<String>| address.as_deref().is_some_and(own);
    // For the parts, the account's main mailbox is the account itself: its filters, spam settings, password and
    // second factor are everybody's. They stay in the account's own tools.
    let single = login.contains('@');
    match op {
        Op::Privileges | Op::ServerInfo => true,
        Op::Session(op) => {
            matches!(op, Session::SignIn | Session::SignOut | Session::Webmail | Session::HasWebmail | Session::WhoAmI)
        }
        // Around the functions. What they stand around comes here on its own.
        Op::Hooks(hooks::Op::Before(_) | hooks::Op::After { .. }) => true,
        Op::Features(features::Op::OfAccount { .. }) => true,
        Op::Security(Security::Strength(StrengthOp::Measure(_) | StrengthOp::Read)) => true,
        // Refuses whoever gave only a password.
        Op::External(External::Connect { .. }) => true,
        Op::Mailbox(op) => match op {
            Own::Me | Own::OpenInbox(_) => true,
            Own::ChangePassword { .. }
            | Own::SetContacts { .. }
            | Own::NewFactor
            | Own::SetFactor { .. }
            | Own::RemoveFactor { .. } => single,
            Own::Factors { .. } | Own::ForgetFactor { .. } => false,
        },
        Op::Mail(op) => match op {
            // The answer has only what belongs to the mailbox.
            Mail::Overview { .. } => true,
            Mail::Usage { addresses, .. } => addresses.iter().all(|a| own(a)),
            Mail::Folders { address, .. } | Mail::Expunge { address, .. } | Mail::SendSettings { address, .. } => {
                own(address)
            }
            Mail::ChangeMailbox { address, change: Change::AutoCreate(_), .. } => own(address),
            // Programs, and refusing mail for everybody, are the account's.
            Mail::AddForwarders { address, to, .. } => {
                single && own(address) && to.iter().all(|t| matches!(t, Target::Address(_)))
            }
            Mail::DeleteForwarder { address, .. }
            | Mail::SetResponder { address, .. }
            | Mail::OrderFilters { address, .. } => single && own(address),
            Mail::StoreFilter { address, filter, .. } => single && mine(address) && filter.actions.iter().all(harmless),
            Mail::ChangeFilter { address, .. } | Mail::TryFilters { address, .. } => single && mine(address),
            Mail::SetSpam { change: SpamChange::DeleteFrom { address, .. }, .. } => single && mine(address),
            _ => false,
        },
        Op::Protection(op) => match op {
            Protection::WaitingBoxes { .. } => true,
            Protection::SetWaiting { address, .. } | Protection::Waiting { address, .. } => own(address),
            _ => false,
        },
        Op::Calendars(op) => match op {
            Calendars::Users { .. } => true,
            Calendars::Work { user, .. } => own(user),
            Calendars::Share { share, .. } => single && own(&share.from) && same_domain(login, &share.to),
            // Also what somebody else shares with this one.
            Calendars::Unshare { from, to, .. } => single && (own(from) || own(to)),
            Calendars::SetCommon { .. } | Calendars::Mine => false,
        },
        Op::Delivery(op) => match op {
            Delivery::Search { account: Some(_), .. } => single,
            Delivery::Trace { account: Some(_), address } => single && own(address),
            _ => false,
        },
        // Only for lists that the account handed over: `lists` looks.
        Op::Lists(op) => {
            single
                && match op {
                    Lists::Change { settings, .. } => settings.password.is_none(),
                    Lists::Names { .. }
                    | Lists::List { .. }
                    | Lists::Members { .. }
                    | Lists::AddMembers { .. }
                    | Lists::RemoveMember { .. }
                    | Lists::SetMember { .. }
                    | Lists::Waiting { .. }
                    | Lists::DecidePost { .. }
                    | Lists::DecideMember { .. } => true,
                    Lists::Create { .. }
                    | Lists::Delete { .. }
                    | Lists::Delegates { .. }
                    | Lists::ChangeDelegates { .. } => false,
                }
        }
        _ => false,
    }
}

/// `mail` looks at the folder of `Save`, once it knows which one is meant.
fn harmless(action: &Action) -> bool {
    match action {
        Action::Deliver(to) => to.contains('@'),
        Action::Save(_) | Action::Fail | Action::Finish => true,
        Action::Pipe(_) => false,
    }
}
