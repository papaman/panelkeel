//! What became of messages. Exim's own log is the record: the panel keeps no
//! copy, so nothing can differ from it.
//!
//! Every line belongs to one or two accounts, the sender's and the
//! recipient's. Each sees its own side: what the other did with the message,
//! such as forward it, is not shown.

mod log;
mod senders;
mod trace;

use crate::settings::{Key, KeyKind};
use crate::{Caller, FakeSystem, Inner, Panel, access, internal, now, reject, session, store, system};
use log::{Attempt, Event, Message};
use panelkeel_places::here;
use panelkeel_proto::delivery::*;
use panelkeel_proto::watch::ROUTER_SOCKET;
use panelkeel_proto::{Failure, Op as AnyOp, read_message, write_message};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::net::UnixStream;
use std::time::Duration;

/// Exim's log is rotated each day and kept for ten, by the distribution's own rule.
const DAYS: Key = Key::main("exim_retention_days", KeyKind::Number(1, 10), "10", "delivery");

pub const SETTINGS: &[Key] = &[
    DAYS,
    senders::WATCH,
    senders::RECIPIENTS,
    senders::ACTION,
    senders::PER_DAY,
    senders::BAD_PERCENT,
    senders::BAD_LEAST,
];

pub use senders::Told;
pub(crate) use senders::defer_fail_least;

/// An answer with more is cut, so that it stays below the size of the largest message.
const MOST: usize = 50_000;
/// The names in lists of the most frequent.
const TOP: usize = 50;

pub type Router = Box<dyn Fn(&str) -> io::Result<String> + Send>;

pub trait System {
    /// Exim's logs with lines after this time, the oldest first.
    fn mail_logs(&self, since: i64) -> io::Result<Vec<Box<dyn Read + Send>>>;
    /// Asks Exim where an address leads. It looks into the DNS, which the broker cannot.
    fn router(&self) -> Router;
}

impl System for system::Linux {
    fn mail_logs(&self, since: i64) -> io::Result<Vec<Box<dyn Read + Send>>> {
        let dir = here().exim_logs;
        let entries = match std::fs::read_dir(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(vec![]),
            other => other?,
        };
        let mut all = BTreeMap::new();
        for entry in entries {
            let name = entry?.file_name().to_string_lossy().into_owned();
            if name != "mainlog" && !name.starts_with("mainlog.") && !name.starts_with("mainlog-") {
                continue;
            }
            let path = format!("{dir}/{name}");
            let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
            // Rotated away at this moment.
            let Ok(file) = std::fs::OpenOptions::new().read(true).custom_flags(flags).open(path) else { continue };
            let found = file.metadata()?;
            if !found.is_file() || found.mtime() < since {
                continue;
            }
            let log: Box<dyn Read + Send> =
                if name.ends_with(".gz") { Box::new(flate2::read::MultiGzDecoder::new(file)) } else { Box::new(file) };
            // By time. The number keeps one that was renamed meanwhile from coming twice.
            all.entry((found.mtime(), found.mtime_nsec(), found.ino())).or_insert(log);
        }
        Ok(all.into_values().collect())
    }

    fn router(&self) -> Router {
        Box::new(|address| {
            let stream = UnixStream::connect(ROUTER_SOCKET)
                .map_err(|e| io::Error::new(e.kind(), format!("{ROUTER_SOCKET} does not answer: {e}")))?;
            stream.set_read_timeout(Some(Duration::from_secs(40)))?;
            stream.set_write_timeout(Some(Duration::from_secs(5)))?;
            write_message(&stream, &address)?;
            read_message(&stream, 1 << 20)
        })
    }
}

/// The name with which the program for mailing lists signs in.
const LISTS: &str = "panelkeel-lists";

/// Who had an address at some time, by what is known now.
struct Book {
    host: String,
    /// The account, and since when it has the domain.
    domains: HashMap<String, (String, i64)>,
    accounts: HashMap<String, i64>,
}

impl Book {
    fn new(state: &store::State, host: String) -> Self {
        let mut domains = HashMap::new();
        for user in state.accounts.keys() {
            for domain in crate::mail::domains_of(state, user) {
                let since = state.mail.domains_since.get(&domain).copied().unwrap_or(i64::MAX);
                domains.insert(domain, (user.clone(), since));
            }
        }
        let named = &state.account_part.named;
        let since = |user: &String, made: i64| named.get(user).map_or(made, |at| made.max(*at));
        let accounts = state.accounts.iter().map(|(u, a)| (u.clone(), since(u, a.created_at))).collect();
        Self { host, domains, accounts }
    }

    fn account<'a>(&self, user: &'a str, at: i64) -> Option<&'a str> {
        self.accounts.get(user).filter(|since| at >= **since).map(|_| user)
    }

    /// The account that has this address. Of an account with a name from before, or a
    /// domain that moved, nobody sees what was before.
    fn owner<'a>(&'a self, address: &'a str, at: i64) -> Option<&'a str> {
        let Some((name, domain)) = address.rsplit_once('@') else { return self.account(address, at) };
        if domain.eq_ignore_ascii_case(&self.host) {
            return self.account(name.split('+').next()?, at);
        }
        let (user, since) = self.domains.get(&domain.to_ascii_lowercase())?;
        (at >= *since).then_some(user)
    }

    /// The account whose sign-in or program sent the message. `root` is every
    /// other user of the system, and empty is somebody elsewhere. Undocumented.
    fn sender<'a>(&'a self, m: &'a Message) -> &'a str {
        // What a mailing list passes on is the mail of the account that has the list.
        if m.login == LISTS {
            return self.owner(&m.sender, m.sent).unwrap_or_default();
        }
        match (m.login.is_empty(), m.program.is_empty()) {
            (false, _) => self.owner(&m.login, m.sent).unwrap_or_default(),
            (_, false) if self.accounts.contains_key(&m.program) => {
                self.account(&m.program, m.sent).unwrap_or_default()
            }
            (_, false) => "root",
            _ => "",
        }
    }
}

/// Whose side of the deliveries is shown.
struct View {
    /// None: every account's.
    accounts: Option<BTreeSet<String>>,
    /// Where the forwarders of these accounts lead, in small letters. `@domain` is all of a domain.
    targets: HashSet<String>,
    /// Only what this mailbox sent and got.
    mailbox: Option<String>,
}

impl View {
    fn of(state: &store::State, accounts: BTreeSet<String>) -> Self {
        let mut targets = HashSet::new();
        for m in accounts.iter().filter_map(|a| state.mail.accounts.get(a)) {
            let named = m.forwarders.values().flatten().chain(m.defaults.values()).chain(&m.forward);
            targets.extend(named.map(|t| t.to_ascii_lowercase()));
            targets.extend(m.domain_forwards.values().map(|d| format!("@{d}")));
        }
        Self { accounts: Some(accounts), targets, mailbox: None }
    }

    /// The side of one mailbox of the account.
    fn of_mailbox(state: &store::State, account: &str, login: &str) -> Self {
        let mail = state.mail.accounts.get(account);
        let targets = mail.and_then(|m| m.forwarders.get(login)).into_iter().flatten().map(|t| t.to_ascii_lowercase());
        let targets = targets.collect();
        Self { accounts: Some([account.to_owned()].into()), targets, mailbox: Some(login.into()) }
    }

    /// `login` and `address` belong to the account in question.
    fn is_mine(&self, address: &str) -> bool {
        let Some(own) = &self.mailbox else { return true };
        // Mail to `name+folder@domain` is the mailbox's too.
        address.rsplit_once('@').is_some_and(|(name, domain)| {
            let name = name.split('+').next().unwrap_or_default();
            own.eq_ignore_ascii_case(&format!("{name}@{domain}"))
        })
    }

    fn sees(&self, account: &str) -> bool {
        self.accounts.as_ref().is_none_or(|all| all.contains(account))
    }

    fn chose(&self, address: &str) -> bool {
        let address = address.to_ascii_lowercase();
        let domain = address.rfind('@').map(|at| &address[at..]);
        self.targets.contains(&address) || domain.is_some_and(|d| self.targets.contains(d))
    }
}

fn is_remote(a: &Attempt) -> bool {
    a.transport.starts_with("remote_smtp")
        || a.transport.is_empty() && matches!(&*a.router, "elsewhere" | "real_owner" | "relay" | "chosen_relay")
}

/// One row, without what the viewer may not know. None: it is not the viewer's business.
fn row(view: &View, book: &Book, m: &Message, a: Attempt) -> Option<Delivery> {
    let user = book.sender(m).to_owned();
    let receiver = book.owner(&a.recipient, a.time).unwrap_or_default().to_owned();
    let last = book.owner(&a.delivered_to, a.time).unwrap_or_default();
    let sent_it = view.sees(&user) && view.is_mine(&m.login);
    let got_it = view.sees(&receiver) && view.is_mine(&a.recipient);
    let has_it = view.sees(last) && view.is_mine(&a.delivered_to);
    if !sent_it && !got_it && !has_it {
        return None;
    }
    let remote = is_remote(&a);
    let mut d = Delivery {
        kind: a.kind,
        time: a.time,
        sent: m.sent,
        id: m.id.clone(),
        sender: m.sender.clone(),
        auth: if !m.login.is_empty() {
            m.auth.clone()
        } else if !m.program.is_empty() {
            "localuser".into()
        } else {
            String::new()
        },
        sign_in: if m.login.is_empty() { m.program.clone() } else { m.login.clone() },
        sender_host: m.host.clone(),
        sender_ip: m.ip.clone(),
        size: m.size,
        spam: m.spam,
        user,
        delivery_user: receiver,
        recipient: a.recipient,
        delivered_to: a.delivered_to,
        host: a.host,
        ip: a.ip,
        router: a.router,
        transport: a.transport,
        message: a.message,
        remote,
    };
    if !sent_it {
        [&mut d.user, &mut d.auth, &mut d.sign_in].into_iter().for_each(String::clear);
    }
    if !sent_it && !got_it {
        // Another account's forwarder led here.
        d.delivery_user.clear();
    }
    // How the mail of an address goes on is known to its owner, and to who gets it. For a
    // forwarder of a forwarder even the first owner knows only the next step.
    let same = d.delivered_to.eq_ignore_ascii_case(&d.recipient);
    if !same && !has_it && !(got_it && (!d.delivered_to.contains('@') || view.chose(&d.delivered_to))) {
        d.delivered_to = d.recipient.clone();
        [&mut d.host, &mut d.ip, &mut d.router, &mut d.transport, &mut d.message].into_iter().for_each(String::clear);
        d.remote = false;
    }
    Some(d)
}

fn waiting(m: &Message, recipient: &str) -> Attempt {
    Attempt { recipient: recipient.into(), delivered_to: recipient.into(), ..Attempt::empty(Kind::InProgress, m.sent) }
}

/// A filter with its texts in small letters.
struct Wanted(Filter);

impl Wanted {
    fn new(mut f: Filter) -> Self {
        for text in [&mut f.sender, &mut f.recipient, &mut f.host] {
            *text = text.to_lowercase();
        }
        if f.end <= 0 {
            f.end = i64::MAX;
        }
        Self(f)
    }

    fn during(&self, at: i64) -> bool {
        (self.0.start..=self.0.end).contains(&at)
    }

    /// Compares only what the viewer is shown, or a search would tell what is hidden.
    fn fits(&self, d: &Delivery) -> bool {
        let f = &self.0;
        let has = |texts: &[&String], part: &String| {
            part.is_empty() || texts.iter().any(|t| t.to_lowercase().contains(part.as_str()))
        };
        let place = match f.place {
            Where::Everywhere => true,
            Where::Remote => d.remote,
            Where::Local => !d.remote,
            Where::RemoteOrFailed => d.remote || matches!(d.kind, Kind::Defer | Kind::Failure),
        };
        place
            && self.during(d.time)
            && (f.kinds.is_empty() || f.kinds.contains(&d.kind))
            && has(&[&d.sender, &d.sign_in], &f.sender)
            && has(&[&d.recipient, &d.delivered_to], &f.recipient)
            && has(&[&d.sender_host, &d.sender_ip, &d.host, &d.ip], &f.host)
            && (f.id.is_empty() || d.id == f.id)
            && (f.user.is_empty() || [&d.user, &d.delivery_user].contains(&&f.user))
    }
}

/// What a question needs of the state, so that the logs are read without it.
struct Desk {
    book: Book,
    view: View,
    logs: Vec<Box<dyn Read + Send>>,
}

impl<S: system::System> Inner<S> {
    fn desk(&self, view: View, start: i64) -> Result<Desk, Failure> {
        let Some(host) = self.system.mail_host() else {
            return reject("No mail server is set up on this server.");
        };
        let oldest = now() - self.store.state.settings.number(&DAYS) as i64 * 86400;
        // A message in a log can have come this much earlier: then Exim gives up.
        let longest = (crate::mailserver::retry_days(&self.store.state.mailserver) + 1) * 86400;
        let logs = self.system.mail_logs(start.max(oldest) - longest).map_err(internal("read the mail log"))?;
        Ok(Desk { book: Book::new(&self.store.state, host), view, logs })
    }

    fn view(&self, caller: &Caller, account: Option<&String>) -> Result<View, Failure> {
        let state = &self.store.state;
        if let Some(account) = account {
            caller.may_use(account)?;
            self.account(account)?;
            return Ok(match &caller.mailbox {
                Some(login) => View::of_mailbox(state, account, login),
                None => View::of(state, [account.clone()].into()),
            });
        }
        caller.need("track-email")?;
        if caller.is_administrator() {
            return Ok(View { accounts: None, targets: HashSet::new(), mailbox: None });
        }
        Ok(View::of(state, state.accounts.keys().filter(|a| caller.reaches(a)).cloned().collect()))
    }

    /// The time from which this server still tells about its mail.
    fn oldest(&self) -> i64 {
        now() - self.store.state.settings.number(&DAYS) as i64 * 86400
    }
}

fn failed(e: io::Error) -> Failure {
    internal("read the mail log")(e)
}

impl<S: system::System> Panel<S> {
    pub(crate) fn run_delivery(&self, caller: &Caller, op: Op) -> Result<Reply, Failure> {
        let op = AnyOp::Delivery(op);
        session::gate(caller, &op)?;
        let inner = self.lock();
        access::check(&inner, caller, &op)?;
        let AnyOp::Delivery(op) = op else { return Err(Failure::AccessDenied) };
        let oldest = inner.oldest();
        // One after the other: a busy server's log is long, and nobody should keep all processors busy with it.
        let alone = |desk: Desk| (self.delivery.lock().unwrap_or_else(|e| e.into_inner()), desk);
        match op {
            Op::Search { account, mut filter } => {
                filter.start = filter.start.max(oldest);
                let desk = inner.desk(inner.view(caller, account.as_ref())?, filter.start)?;
                drop(inner);
                let (_one, desk) = alone(desk);
                search(desk, filter).map_err(failed)
            }
            Op::Senders { account, mut filter } => {
                filter.start = filter.start.max(oldest);
                let desk = inner.desk(inner.view(caller, account.as_ref())?, filter.start)?;
                let about: HashMap<_, _> = inner
                    .store
                    .state
                    .accounts
                    .iter()
                    .map(|(u, a)| (u.clone(), (a.owner.clone(), a.domain.clone())))
                    .collect();
                drop(inner);
                let (_one, desk) = alone(desk);
                let mut all = senders(desk, filter).map_err(failed)?;
                for s in &mut all {
                    (s.owner, s.main_domain) = about.get(&s.user).cloned().unwrap_or_default();
                }
                Ok(Reply::Senders(all))
            }
            Op::Recipients { account, start, end } => {
                caller.need("track-email")?;
                let desk = inner.desk(inner.view(caller, Some(&account))?, start.max(oldest))?;
                drop(inner);
                let (_one, desk) = alone(desk);
                let who = |_: &str, m: &Message| m.sender.to_lowercase();
                different(desk, (start.max(oldest), end), who, |_, to| to.to_lowercase()).map_err(failed)
            }
            Op::Pairs { start, end } => {
                let desk = inner.desk(inner.view(caller, None)?, start.max(oldest))?;
                drop(inner);
                let (_one, desk) = alone(desk);
                let pair = |m: &Message, to: &str| format!("{} {to}", m.sender).to_lowercase();
                different(desk, (start.max(oldest), end), |user, _| user.to_owned(), pair).map_err(failed)
            }
            Op::Summary { start, end } => {
                caller.need("all")?;
                let desk =
                    inner.desk(View { accounts: None, targets: HashSet::new(), mailbox: None }, start.max(oldest))?;
                drop(inner);
                let (_one, desk) = alone(desk);
                summary(desk, start.max(oldest), end).map_err(failed)
            }
            Op::Trace { account, address } => {
                let Some(host) = inner.system.mail_host() else {
                    return reject("No mail server is set up on this server.");
                };
                let mine = match &account {
                    Some(account) => {
                        caller.may_use(account)?;
                        inner.account(account)?;
                        Some(account.clone())
                    }
                    None => {
                        caller.need("mailcheck")?;
                        None
                    }
                };
                let address = panelkeel_proto::delivery::address(&address).map_err(Failure::Rejected)?;
                let book = Book::new(&inner.store.state, host);
                let reached: Option<BTreeSet<String>> = match mine {
                    Some(account) => Some([account].into()),
                    None if caller.is_administrator() => None,
                    None => Some(book.accounts.keys().filter(|a| caller.reaches(a)).cloned().collect()),
                };
                // The same words, whoever else has the address or if nobody does.
                if let (None, Some(reached)) = (&account, &reached)
                    && !book.owner(&address, i64::MAX).is_some_and(|o| reached.contains(o))
                {
                    return reject("The address belongs to none of your accounts.");
                }
                let router = inner.system.router();
                drop(inner);
                // An address is private if it is here and not one of these accounts'.
                let private = |address: &str| {
                    let Some(reached) = &reached else { return false };
                    let Some((_, domain)) = address.rsplit_once('@') else { return true };
                    let domain = domain.to_ascii_lowercase();
                    let here = domain.eq_ignore_ascii_case(&book.host) || book.domains.contains_key(&domain);
                    if let Some(own) = &caller.mailbox {
                        return here && !address.eq_ignore_ascii_case(own);
                    }
                    here && !book.owner(address, i64::MAX).is_some_and(|o| reached.contains(o))
                };
                trace::trace(&address, &private, router).map(Reply::Route)
            }
        }
    }
}

fn search(desk: Desk, filter: Filter) -> io::Result<Reply> {
    let Desk { book, view, logs } = desk;
    let most = match filter.most {
        0 => MOST,
        n => n.min(MOST),
    };
    let asked_for_all = filter.most == 0 || filter.most > MOST;
    let wanted = Wanted::new(filter);
    let mut found: BTreeMap<Kind, VecDeque<Delivery>> = BTreeMap::new();
    let mut cut = false;
    log::read(logs, &mut |event| {
        let (m, a) = match event {
            Event::Tried(m, a) => (&*m, a),
            Event::Refused(m, a) => (m, a),
            Event::Waiting(m, r) => (m, waiting(m, r)),
            Event::Arrived(_) | Event::Done(..) => return,
        };
        // The cheapest question first.
        if !wanted.during(a.time) {
            return;
        }
        if let Some(d) = row(&view, &book, m, a).filter(|d| wanted.fits(d)) {
            let all = found.entry(d.kind).or_default();
            all.push_back(d);
            if all.len() > most {
                all.pop_front();
                cut = asked_for_all;
            }
        }
    })?;
    let mut rows: Vec<_> = found.into_values().flatten().collect();
    rows.sort_by_key(|d| d.time);
    if rows.len() > MOST {
        cut |= asked_for_all;
        rows.drain(..rows.len() - MOST);
    }
    Ok(Reply::Found { rows, cut })
}

fn senders(desk: Desk, filter: Filter) -> io::Result<Vec<Sender>> {
    let Desk { book, view, logs } = desk;
    let wanted = Wanted::new(filter);
    let mut all: BTreeMap<(String, String), Sender> = BTreeMap::new();
    let mut count = |m: &Message, a: Option<Attempt>, first: Option<&mut bool>| {
        let user = book.sender(m);
        if !view.sees(user) || !wanted.during(m.sent.max(a.as_ref().map_or(0, |a| a.time))) {
            return;
        }
        let arrival = a.is_none();
        let limit = a.as_ref().is_some_and(|a| a.message.contains(LIMIT));
        let Some(d) = row(&view, &book, m, a.unwrap_or_else(|| waiting(m, ""))) else { return };
        // An arrival has no place yet: it counts with its first delivery that fits.
        if arrival && wanted.0.place != Where::Everywhere || !wanted.fits(&d) {
            return;
        }
        let domain = m.sender.rsplit_once('@').map_or(String::new(), |(_, d)| d.to_ascii_lowercase());
        let s = all.entry((user.to_owned(), domain.clone())).or_insert_with(|| Sender {
            user: user.to_owned(),
            domain,
            ..Sender::default()
        });
        s.reached_limit |= limit;
        if let Some(counted) = first
            && wanted.during(m.sent)
            && !std::mem::replace(counted, true)
        {
            s.counts.sent += 1;
            s.counts.bytes += m.size;
        }
        if !arrival {
            *match d.kind {
                Kind::Success => &mut s.counts.success,
                Kind::Defer => &mut s.counts.defer,
                Kind::Failure => &mut s.counts.failure,
                Kind::InProgress => &mut s.counts.in_progress,
            } += 1;
        }
    };
    log::read(logs, &mut |event| match event {
        Event::Arrived(m) => {
            let mut counted = false;
            count(m, None, Some(&mut counted));
            m.counted = counted;
        }
        Event::Tried(m, a) => {
            let mut counted = m.counted;
            count(m, Some(a), Some(&mut counted));
            m.counted = counted;
        }
        Event::Refused(m, a) => count(m, Some(a), None),
        Event::Waiting(m, r) => {
            let mut counted = m.counted;
            count(m, Some(waiting(m, r)), Some(&mut counted));
        }
        Event::Done(..) => {}
    })?;
    Ok(all.into_values().collect())
}

/// Part of the text in exim4.conf.
const LIMIT: &str = "has reached its limit of messages per hour";

/// How many different `what` each `who` has. Only for messages of accounts.
fn different(
    desk: Desk,
    (start, end): (i64, i64),
    who: impl Fn(&str, &Message) -> String,
    what: impl Fn(&Message, &str) -> String,
) -> io::Result<Reply> {
    let Desk { book, view, logs } = desk;
    let mut all: BTreeMap<String, HashSet<u64>> = BTreeMap::new();
    let end = if end <= 0 { i64::MAX } else { end };
    let random = std::hash::RandomState::new();
    log::read(logs, &mut |event| {
        if let Event::Arrived(m) = event
            && (start..=end).contains(&m.sent)
        {
            let user = book.sender(m);
            if book.accounts.contains_key(user) && view.sees(user) {
                let seen = all.entry(who(user, m)).or_default();
                // Only a number for each, because there can be millions.
                seen.extend(m.recipients.iter().map(|to| std::hash::BuildHasher::hash_one(&random, what(m, to))));
            }
        }
    })?;
    Ok(Reply::Numbers(all.into_iter().map(|(k, v)| (k, v.len() as u64)).collect()))
}

fn summary(desk: Desk, start: i64, end: i64) -> io::Result<Reply> {
    use chrono::{Local, TimeZone, Timelike};
    const STEPS: [u64; 7] = [60, 300, 900, 3600, 6 * 3600, 86400, u64::MAX];
    let end = if end <= 0 { i64::MAX } else { end };
    let mut s = Summary { hours: vec![(0, 0); 24], waiting: STEPS.map(|n| (n, 0)).into(), ..Summary::default() };
    let hour = |at: i64| Local.timestamp_opt(at, 0).earliest().map_or(0, |t| t.hour() as usize);
    // Texts that others choose could be new each time, so each list has a largest length.
    #[derive(Default)]
    struct Table(HashMap<String, (u64, u64)>);
    impl Table {
        fn add(&mut self, name: &str, bytes: u64) {
            if let Some(n) = self.0.get_mut(name) {
                *n = (n.0 + 1, n.1 + bytes);
            } else if self.0.len() < 200_000 {
                self.0.insert(name.chars().take(300).collect(), (1, bytes));
            }
        }
        fn top(self) -> Vec<(String, u64, u64)> {
            let mut all: Vec<_> = self.0.into_iter().map(|(name, (n, bytes))| (name, n, bytes)).collect();
            all.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            all.truncate(TOP);
            all
        }
    }
    let [mut transports, mut senders, mut hosts, mut places, mut refusals, mut errors]: [Table; 6] = Default::default();
    log::read(desk.logs, &mut |event| match event {
        Event::Arrived(m) if (start..=end).contains(&m.sent) => {
            s.received.sent += 1;
            s.received.bytes += m.size;
            s.hours[hour(m.sent)].0 += 1;
            senders.add(if m.sender.is_empty() { "<>" } else { &m.sender }, m.size);
            if !m.ip.is_empty() && m.login.is_empty() {
                hosts.add(&format!("{} [{}]", m.host, m.ip), m.size);
            }
        }
        Event::Tried(m, a) if (start..=end).contains(&a.time) => match a.kind {
            Kind::Success => {
                s.received.success += 1;
                s.hours[hour(a.time)].1 += 1;
                transports.add(if a.transport.is_empty() { "discarded" } else { &a.transport }, m.size);
                let domain = a.recipient.rsplit_once('@').map_or("", |(_, d)| d);
                places.add(&domain.to_lowercase(), m.size);
            }
            Kind::Defer => {
                s.received.defer += 1;
                errors.add(&a.message, 0);
            }
            _ => {
                s.received.failure += 1;
                errors.add(&a.message, 0);
            }
        },
        Event::Refused(_, a) if (start..=end).contains(&a.time) => {
            s.refused += 1;
            refusals.add(&a.message, 0);
        }
        Event::Done(m, seconds) if (start..=end).contains(&(m.sent + seconds as i64)) => {
            if let Some(step) = s.waiting.iter_mut().find(|(most, _)| seconds <= *most) {
                step.1 += 1;
            }
        }
        Event::Waiting(m, _) if (start..=end).contains(&m.sent) => s.received.in_progress += 1,
        _ => {}
    })?;
    s.transports = transports.top();
    (s.senders, s.sending_hosts, s.destinations) = (senders.top(), hosts.top(), places.top());
    let short = |t: Table| t.top().into_iter().map(|(text, n, _)| (text, n)).collect();
    (s.refusals, s.errors) = (short(refusals), short(errors));
    Ok(Reply::Summary(Box::new(s)))
}

/// What the tests' system remembers for this part.
#[derive(Default)]
pub struct Fake {
    pub log: String,
    /// What Exim says about each address.
    pub routes: BTreeMap<String, String>,
}

impl System for FakeSystem {
    fn mail_logs(&self, _: i64) -> io::Result<Vec<Box<dyn Read + Send>>> {
        Ok(vec![Box::new(io::Cursor::new(self.delivery.log.clone().into_bytes()))])
    }
    fn router(&self) -> Router {
        let routes = self.delivery.routes.clone();
        Box::new(move |a| routes.get(a).cloned().ok_or_else(|| io::ErrorKind::ConnectionRefused.into()))
    }
}

#[cfg(test)]
mod tests;
