//! Watches who sends how much, and how much of it cannot be delivered.
//!
//! The mail server's log is read every ten minutes. What the settings say is done with what is in it:
//! a message to the administrator, and an account or a mailbox that stops sending.

use super::{Attempt, Book, Event, LISTS, Message, failed, log};
use crate::settings::{Key, KeyKind, Values};
use crate::{Panel, now, system};
use panelkeel_proto::delivery::Kind;
use panelkeel_proto::mail::Outgoing;
use panelkeel_proto::server::Importance;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{self, Read};

const PART: &str = "mail";
pub const WATCH: Key = Key::main("email_outbound_spam_detect_enable", KeyKind::Flag, "1", PART);
pub const RECIPIENTS: Key =
    Key::main("email_outbound_spam_detect_threshold", KeyKind::Number(1, 1_000_000), "500", PART);
pub const ACTION: Key =
    Key::main("email_outbound_spam_detect_action", KeyKind::Choice(&["noaction", "hold", "block"]), "noaction", PART);
pub const PER_DAY: Key = Key::main("emailsperdaynotify", KeyKind::NumberOr(1, 100_000_000, "undef"), "undef", PART);
pub const BAD_PERCENT: Key =
    Key::main("email_send_limits_max_defer_fail_percentage", KeyKind::NumberOr(1, 100, "undef"), "undef", PART);
pub const BAD_LEAST: Key =
    Key::main("email_send_limits_min_defer_fail_to_trigger_protection", KeyKind::Number(1, 1_000_000), "5", PART);

const HOUR: i64 = 3600;

/// When the administrator last heard about a sender. What was sent before does not count again: whom the
/// administrator lets send after a message is not stopped for the same mail. A restart of the panel forgets it.
#[derive(Default)]
pub struct Told {
    recipients: HashMap<String, i64>,
    per_day: HashMap<String, i64>,
}

pub(crate) fn defer_fail_least(v: &Values) -> u64 {
    v.number(&BAD_LEAST)
}

/// What the log says, by sender.
#[derive(Default)]
struct Seen {
    /// Address or account that signed in, its account, and the different recipients of the last hour.
    recipients: HashMap<String, (String, HashSet<String>)>,
    /// Account, and its recipients of the last day.
    per_day: HashMap<String, u64>,
    /// Account, message and recipient, and whether the last try in this hour went wrong.
    tries: HashMap<String, HashMap<(String, String), bool>>,
}

/// The name that a mailbox has in the record: the main one, and programs, have that of the account.
fn sender_name(book: &Book, m: &Message, account: &str) -> String {
    match m.login.rsplit_once('@') {
        Some((_, domain)) if !domain.eq_ignore_ascii_case(&book.host) => m.login.to_ascii_lowercase(),
        _ => account.to_owned(),
    }
}

fn look(book: &Book, told: &Told, logs: Vec<Box<dyn Read + Send>>, now: i64) -> io::Result<Seen> {
    let mut seen = Seen::default();
    let since = |all: &HashMap<String, i64>, name: &str, first: i64| all.get(name).map_or(first, |t| first.max(*t));
    log::read(logs, &mut |event| match event {
        Event::Arrived(m) => {
            let account = book.sender(m);
            if account.is_empty() || account == "root" {
                return;
            }
            if m.sent > since(&told.per_day, account, now - 24 * HOUR) {
                *seen.per_day.entry(account.into()).or_default() += m.recipients.len() as u64;
            }
            // Documented: mailing lists do not count here.
            let name = sender_name(book, m, account);
            if m.login != LISTS && m.sent > since(&told.recipients, &name, now - HOUR) {
                let (_, all) = seen.recipients.entry(name).or_insert_with(|| (account.into(), HashSet::new()));
                all.extend(m.recipients.iter().map(|r| r.to_ascii_lowercase()));
            }
        }
        Event::Tried(m, Attempt { kind, time, recipient, .. }) if time > now - HOUR => {
            let account = book.sender(m);
            if !account.is_empty() && account != "root" {
                let one = (m.id.clone(), recipient.to_ascii_lowercase());
                let wrong = matches!(kind, Kind::Defer | Kind::Failure);
                seen.tries.entry(account.into()).or_default().insert(one, wrong);
            }
        }
        _ => {}
    })?;
    Ok(seen)
}

impl<S: system::System> Panel<S> {
    /// One look at the log. The log is read without the lock of the state.
    pub fn watch_senders(&self) {
        if let Err(e) = self.look_at_senders() {
            panelkeel_log::error!("the mail log was not checked for senders: {e:?}");
        }
    }

    fn look_at_senders(&self) -> Result<(), panelkeel_proto::Failure> {
        let mut told = self.delivery.lock().unwrap_or_else(|e| e.into_inner());
        let at = now();
        let (watch, most, action, per_day, least, share, paused, book, logs) = {
            let p = self.lock();
            let state = &p.store.state;
            let Some(host) = p.system.mail_host() else { return Ok(()) };
            let v = &state.settings;
            let server = v.maybe(&BAD_PERCENT);
            let share: BTreeMap<String, u64> = state
                .accounts
                .iter()
                .filter_map(|(u, a)| {
                    // Undocumented: the smaller of the two counts, as for the messages per hour.
                    let all = [a.limits.defer_fail_percentage, server];
                    Some((u.clone(), all.into_iter().flatten().filter(|n| *n > 0).min()?))
                })
                .collect();
            let paused: BTreeSet<String> =
                state.mail.accounts.iter().filter(|(_, m)| m.paused).map(|(u, _)| u.clone()).collect();
            let (watch, per_day) = (v.flag(&WATCH), v.maybe(&PER_DAY));
            if !watch && per_day.is_none() && share.is_empty() && paused.is_empty() {
                return Ok(());
            }
            let first = at - if per_day.is_some() { 24 * HOUR } else { HOUR };
            let logs = p.system.mail_logs(first).map_err(failed)?;
            let action = match v.text(&ACTION) {
                "hold" => Some(Outgoing::Held),
                "block" => Some(Outgoing::Refused),
                _ => None,
            };
            let book = Book::new(state, host);
            (watch, v.number(&RECIPIENTS), action, per_day, v.number(&BAD_LEAST), share, paused, book, logs)
        };
        let seen = look(&book, &told, logs, at).map_err(failed)?;

        let stop: BTreeSet<String> = seen
            .tries
            .iter()
            .filter(|(account, tries)| {
                let bad = tries.values().filter(|wrong| **wrong).count() as u64;
                let Some(share) = share.get(*account) else { return false };
                bad >= least && bad * 100 >= share * tries.len() as u64
            })
            .map(|(account, _)| account.clone())
            .collect();
        if stop != paused {
            let mut p = self.lock();
            let mut state = p.store.state.clone();
            for (user, m) in &mut state.mail.accounts {
                m.paused = stop.contains(user);
            }
            p.record_mail(state)?;
        }
        for account in stop.difference(&paused) {
            self.warn(
                &format!("{account} cannot send mail for now"),
                &format!(
                    "Too much of the mail that the account “{account}” sent in the last hour failed or was put off. \
                     It can send again when the share is below the limit, usually within an hour."
                ),
            );
        }

        for (name, (account, all)) in seen.recipients.iter().filter(|(_, (_, all))| watch && all.len() as u64 > most) {
            told.recipients.insert(name.clone(), at);
            let done = match action {
                None => "Nothing was changed.",
                Some(what) => match self.lock().stop_sender(account, name, what) {
                    Ok(()) if what == Outgoing::Held => "Its mail is kept in the queue until somebody allows it again.",
                    Ok(()) => "It cannot send mail until somebody allows it again.",
                    Err(e) => {
                        panelkeel_log::error!("{name} was not stopped from sending: {e:?}");
                        "It could not be stopped from sending. The panel's log says why."
                    }
                },
            };
            self.warn(
                &format!("{name} may be sending spam"),
                &format!(
                    "“{name}” of the account “{account}” wrote to {} different addresses within an hour. {done}",
                    all.len()
                ),
            );
        }
        for (account, count) in seen.per_day.iter().filter(|(_, n)| per_day.is_some_and(|most| **n > most)) {
            told.per_day.insert(account.clone(), at);
            self.warn(
                &format!("{account} sends much mail"),
                &format!("The account “{account}” sent mail to {count} recipients within a day."),
            );
        }
        // What is older than a day cannot matter any more.
        told.recipients.retain(|_, t| *t > at - 24 * HOUR);
        told.per_day.retain(|_, t| *t > at - 24 * HOUR);
        Ok(())
    }

    fn warn(&self, subject: &str, text: &str) {
        panelkeel_log::warn!("{subject}");
        self.send_notice(None, Importance::High, subject, text);
    }
}

impl<S: system::System> crate::Inner<S> {
    fn stop_sender(&mut self, account: &str, name: &str, what: Outgoing) -> Result<(), panelkeel_proto::Failure> {
        self.change_mail(account, |m| {
            // Without a mailbox it is the main one, or the account's programs.
            let now = m.boxes.get_mut(name).map_or(&mut m.outgoing, |b| &mut b.outgoing);
            // What an administrator refused is not opened up to waiting.
            if *now == Outgoing::Allowed {
                *now = what;
            }
            Ok(())
        })
    }
}
