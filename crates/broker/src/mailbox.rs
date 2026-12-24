//! What the owner of one mailbox decides alone: how to sign in, and where
//! messages about it go. Which other operations are open to them says
//! `access::mailbox`.

use crate::mail::AccountMail;
use crate::security::{guard, strength, twofactor};
use crate::{Caller, Inner, Panel, now, personal, reject, session, system, validate};
use panelkeel_proto::security::{Service as Guarded, Use};
use panelkeel_proto::{Auth, Failure, Outcome, Reply as AnyReply, Secret, mail, mailbox::*, session::Service};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::sync::MutexGuard;

const MOST_CONTACTS: usize = 2;
const KNOWN_NETWORKS: usize = 20;
const IF_NOT_YOU: &str = "If this was not you, change the password of the mailbox at once, and ask your provider.";

/// Kept beside the mailbox, and goes with it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Owner {
    pub(crate) open_inbox: bool,
    pub(crate) contacts: Vec<String>,
    pub(crate) notices: Notices,
    /// The newest is the last.
    networks: Vec<ipnet::IpNet>,
    pub(crate) factor: Option<twofactor::Factor>,
}

impl Owner {
    /// From an archive, which anybody can have written.
    pub(crate) fn checked(mut self) -> Self {
        self.contacts.retain(|a| validate::email(a).is_ok());
        self.contacts.truncate(MOST_CONTACTS);
        self.networks.truncate(KNOWN_NETWORKS);
        self.factor = self.factor.filter(twofactor::Factor::is_usable);
        self
    }
}

pub(crate) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    match op {
        Op::Factors { account } => {
            caller.may_use(&account)?;
            p.account(&account)?;
            let m = p.mail_of(&account);
            return Ok(Reply::Factors(m.owners.into_iter().filter(|(_, o)| o.factor.is_some()).map(|o| o.0).collect()));
        }
        Op::ForgetFactor { account, address } => {
            caller.may_use(&account)?;
            p.account(&account)?;
            let login = p.own_mailbox(&account, &address)?;
            if p.mailbox_choices(&account, &login).factor.is_none() {
                return reject("This mailbox has no two-factor sign-in.");
            }
            return p.set_factor(&account, &login, None);
        }
        _ => {}
    }
    let Some(login) = caller.mailbox.clone() else { return Err(Failure::AccessDenied) };
    let account = &caller.user;
    match op {
        Op::Me => p.me(account, login).map(|me| Reply::Me(Box::new(me))),
        Op::OpenInbox(on) => {
            p.change_owner(account, &login, |o| o.open_inbox = on)?;
            Ok(Reply::Done)
        }
        Op::NewFactor => {
            let (secret, address) = twofactor::generate(p, &login)?;
            Ok(Reply::Factor { secret, address })
        }
        Op::RemoveFactor { code } => {
            if p.mailbox_choices(account, &login).factor.is_none() {
                return reject("Two-factor sign-in is not on.");
            }
            let session::How::Mailbox(key) = &caller.how else { return reject("Sign in to webmail for this.") };
            let Some(ip) = p.live.place(key) else { return Err(Failure::AccessDenied) };
            twofactor::check(p, Service::Mail, &login, &code, ip).map_err(|e| match e {
                Failure::AccessDenied => Failure::Rejected("There were too many wrong codes. Try again later.".into()),
                other => other,
            })?;
            p.set_factor(account, &login, None)
        }
        // Handled in `Panel::mailbox_with_password`.
        _ => Err(Failure::AccessDenied),
    }
}

impl<S: system::System> Inner<S> {
    pub(crate) fn mailbox_choices(&self, account: &str, login: &str) -> Owner {
        let mail = self.store.state.mail.accounts.get(account);
        mail.and_then(|m| m.owners.get(login)).cloned().unwrap_or_default()
    }

    /// The mail server knows nothing of this, so its files stay as they are.
    fn change_owner(&mut self, account: &str, login: &str, change: impl FnOnce(&mut Owner)) -> Result<(), Failure> {
        let before = self.mailbox_choices(account, login);
        let mut new = before.clone();
        change(&mut new);
        if new == before {
            return Ok(());
        }
        self.save(|s| {
            let mail = s.mail.accounts.entry(account.into()).or_insert_with(AccountMail::fresh);
            mail.owners.insert(login.into(), new);
        })?;
        Ok(())
    }

    fn me(&self, account: &str, login: String) -> Result<Me, Failure> {
        let o = self.mailbox_choices(account, &login);
        let m = self.mail_of(account);
        let single = login.split_once('@');
        let auto_create = m.boxes.get(&login).map_or(single.is_none() && m.auto_create, |b| b.auto_create);
        Ok(Me {
            address: match single {
                Some(_) => login.clone(),
                None => format!("{login}@{}", self.account(account)?.domain),
            },
            host: self.system.mail_host().unwrap_or_default(),
            folder: folder(&login),
            uuid: crate::calendars::uuid(account, &login),
            open_inbox: o.open_inbox,
            contacts: o.contacts,
            notices: o.notices,
            two_factor: o.factor.map(|f| f.since()),
            two_factor_possible: self.store.state.security.two_factor.is_offered(),
            auto_create,
            lists: m.delegated(&login).cloned().collect(),
            login,
        })
    }

    fn set_factor(&mut self, account: &str, login: &str, factor: Option<twofactor::Factor>) -> Result<Reply, Failure> {
        let what = if factor.is_some() { "on" } else { "off" };
        self.change_owner(account, login, |o| o.factor = factor)?;
        self.live.two_factor.forget_mailbox(login);
        let text = format!("Two-factor sign-in of the mailbox {login} was turned {what}.\n\n{IF_NOT_YOU}");
        self.tell_owner(account, login, &format!("Two-factor sign-in was turned {what}"), &text);
        Ok(Reply::Done)
    }

    fn tell_owner(&mut self, account: &str, login: &str, subject: &str, text: &str) {
        let to = self.mailbox_choices(account, login).contacts;
        self.send_to(&to, subject, text);
    }

    /// The owner signed in, and not the account in their place.
    pub(crate) fn mailbox_opened(&mut self, account: &str, login: &str, ip: IpAddr) {
        let ip = ip.to_canonical();
        let network = personal::network(ip);
        let before = self.mailbox_choices(account, login);
        let known = before.networks.contains(&network);
        if !known {
            let kept = self.change_owner(account, login, |o| {
                o.networks.push(network);
                let surplus = o.networks.len().saturating_sub(KNOWN_NETWORKS);
                o.networks.drain(..surplus);
            });
            if kept.is_err() {
                // Nobody is kept out because of this. The log has the error.
                return;
            }
        }
        if before.notices.sign_in && (!known || before.notices.known_network) {
            let which = if known { "" } else { " This network did not sign in before." };
            let text = format!("Somebody signed in to the webmail of {login} from {ip}.{which}\n\n{IF_NOT_YOU}");
            self.tell_owner(account, login, &format!("Sign-in from {ip}"), &text);
        }
    }

    /// Tells the old addresses too: a thief would change them first.
    fn set_owner_contacts(
        &mut self,
        account: &str,
        login: &str,
        addresses: Vec<String>,
        notices: Notices,
    ) -> Result<Reply, Failure> {
        let mut new: Vec<String> = addresses.iter().map(|a| a.trim().to_owned()).filter(|a| !a.is_empty()).collect();
        new.dedup();
        if new.len() > MOST_CONTACTS {
            return reject(format!("A mailbox has at most {MOST_CONTACTS} contact addresses."));
        }
        for address in &new {
            validate::email(address).map_err(Failure::Rejected)?;
            if address.eq_ignore_ascii_case(login) {
                return reject("Choose another address than this mailbox: who cannot open it needs the message.");
            }
        }
        if notices != Notices::default() && new.is_empty() {
            return reject("Messages about sign-ins need a contact address.");
        }
        let before = self.mailbox_choices(account, login);
        self.change_owner(account, login, |o| {
            o.contacts = new.clone();
            o.notices = notices;
        })?;
        if before.contacts != new {
            let list = |all: &[String]| if all.is_empty() { "none".to_owned() } else { all.join(", ") };
            let text = format!(
                "The contact addresses of the mailbox {login} changed.\n\nBefore: {}\nNow: {}\n\n{IF_NOT_YOU}",
                list(&before.contacts),
                list(&new)
            );
            let mut to = [before.contacts.clone(), new].concat();
            to.sort();
            to.dedup();
            self.send_to(&to, "The contact addresses changed", &text);
        }
        if before.notices.sign_in && !notices.sign_in {
            let text = format!("The mailbox {login} no longer sends messages about sign-ins.\n\n{IF_NOT_YOU}");
            self.send_to(&before.contacts, "A message was turned off", &text);
        }
        Ok(Reply::Done)
    }
}

/// Where the messages are, below the home directory.
pub(crate) fn folder(login: &str) -> String {
    login.split_once('@').map_or("mail".into(), |(name, domain)| format!("mail/{domain}/{name}"))
}

/// A filter of this mailbox may save only there. The rules made the path complete before.
pub(crate) fn saves_at_home(filter: &mail::Filter, home: &str, login: &str) -> Result<(), Failure> {
    let own = format!("{home}/{}/", folder(login));
    let good = |a: &mail::Action| match a {
        mail::Action::Save(path) => path == "/dev/null" || path.starts_with(&own),
        _ => true,
    };
    if filter.actions.iter().all(good) { Ok(()) } else { reject("Choose a folder of this mailbox.") }
}

impl<S: system::System> Panel<S> {
    /// The password is checked without the lock and under the limits of a
    /// sign-in, so that an open session does not help to guess it.
    pub(crate) fn mailbox_with_password(&self, caller: &Caller, op: Op, from: IpAddr) -> Outcome {
        let Some(login) = &caller.mailbox else { return Err(Failure::AccessDenied) };
        let account = &caller.user;
        let reply = match op {
            Op::ChangePassword { old, new } => {
                // First, so that a new password that cannot be used costs no attempt.
                validate::password(&new.0).map_err(Failure::Rejected)?;
                strength::require(&self.lock(), Use::Pop, &new.0)?;
                let mut inner = self.mailbox_confirmed(login, old, from)?;
                crate::mail::change_mailbox(&mut inner, account, login, mail::Change::Password(new))?;
                let text = format!("The password of the mailbox {login} changed.\n\n{IF_NOT_YOU}");
                inner.tell_owner(account, login, "The password changed", &text);
                Reply::Done
            }
            Op::SetContacts { password, addresses, notices } => {
                let mut inner = self.mailbox_confirmed(login, password, from)?;
                inner.set_owner_contacts(account, login, addresses, notices)?
            }
            Op::SetFactor { password, secret, code } => {
                let mut inner = self.mailbox_confirmed(login, password, from)?;
                if inner.mailbox_choices(account, login).factor.is_some() {
                    return reject("Two-factor sign-in is already on. Turn it off first.");
                }
                let (factor, step) = twofactor::prove(secret, &code, now())?;
                let reply = inner.set_factor(account, login, Some(factor))?;
                inner.live.two_factor.code_used(login, step);
                reply
            }
            _ => return Err(Failure::AccessDenied),
        };
        Ok(AnyReply::Mailbox(reply))
    }

    fn mailbox_confirmed(
        &self,
        login: &str,
        password: Secret,
        ip: IpAddr,
    ) -> Result<MutexGuard<'_, Inner<S>>, Failure> {
        let wrong = "The password of the mailbox is not right. After too many attempts, wait 15 minutes.";
        let sign_in = Auth::Password { user: login.into(), password: password.0, service: Service::Mail, ip };
        let verified = self.check_password(&sign_in).map_err(|_| Failure::Rejected(wrong.into()))?;
        let mut inner = self.lock();
        guard::succeeded(&mut inner, Guarded::Panel, login, ip);
        // It may have changed during the check.
        if verified.map(|v| v.field()) != inner.sign_in_field(login, Service::Mail) {
            return reject(wrong);
        }
        Ok(inner)
    }
}

#[cfg(test)]
mod tests;
