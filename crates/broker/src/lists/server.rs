//! Mailman's REST interface, over a socket that only root can reach.

use crate::{FakeSystem, system::Linux};
use panelkeel_proto::lists::*;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const KEY: &str = "/etc/mailman3/panelkeel-key";
const SOCKET: &str = "/run/panelkeel-lists/rest/sock";
const SERVICE: &str = "panelkeel-lists";
/// Python needs a few seconds, and more on a small server.
const START: Duration = Duration::from_secs(60);
/// A post can have 50 MB, and more as text in JSON.
const LARGEST_ANSWER: u64 = 128 << 20;
/// Of each waiting post.
const SHOWN: usize = 10_000;
const SHOWN_POSTS: u64 = 20;

pub trait System {
    fn lists(&self) -> Arc<dyn Server>;
}

/// What the panel needs of the list program. Errors of the kind `NotFound` mean that the list, or what it should have, is not there.
pub trait Server: Send + Sync {
    fn installed(&self) -> bool;
    /// Starts the program and waits until it answers, or stops it.
    fn run(&self, on: bool) -> io::Result<()>;
    fn create(&self, list: &str, owner: &str, settings: &Change) -> io::Result<()>;
    /// Also succeeds if there is no such list.
    fn delete(&self, list: &str) -> io::Result<()>;
    fn list(&self, list: &str) -> io::Result<List>;
    fn change(&self, list: &str, settings: &Change) -> io::Result<()>;
    fn members(&self, list: &str, role: Role, search: &str, page: u32, count: u32) -> io::Result<(u64, Vec<Member>)>;
    fn has_member(&self, list: &str, role: Role, address: &str) -> io::Result<bool>;
    /// Whether a post can be approved with a password.
    fn has_password(&self, list: &str) -> io::Result<bool>;
    /// `Err` inside: this one cannot be added, for this reason.
    fn add_member(&self, list: &str, role: Role, address: &str, how: Joining) -> io::Result<Result<(), String>>;
    /// Whether there was such a member.
    fn remove_member(&self, list: &str, role: Role, address: &str) -> io::Result<bool>;
    fn set_member(&self, list: &str, address: &str, change: MemberChange) -> io::Result<bool>;
    fn waiting(&self, list: &str) -> io::Result<Reply>;
    fn decide_post(&self, list: &str, id: u64, decision: Decision) -> io::Result<()>;
    fn decide_member(&self, list: &str, token: &str, decision: Decision) -> io::Result<()>;
}

fn role(r: Role) -> &'static str {
    match r {
        Role::Member => "member",
        Role::Owner => "owner",
    }
}

fn posts(p: Posts) -> &'static str {
    match p {
        // “accept” would also skip the checks for size and recipients.
        Posts::Accept => "defer",
        Posts::Hold => "hold",
        Posts::Reject => "reject",
        Posts::Discard => "discard",
    }
}

fn posts_of(v: &Value) -> Option<Posts> {
    match v.as_str()? {
        "accept" | "defer" => Some(Posts::Accept),
        "hold" => Some(Posts::Hold),
        "reject" => Some(Posts::Reject),
        "discard" => Some(Posts::Discard),
        _ => None,
    }
}

fn joins(j: Joins) -> &'static str {
    match j {
        Joins::Confirm => "confirm",
        Joins::Approve => "moderate",
        Joins::Both => "confirm_then_moderate",
    }
}

fn joins_of(v: &Value) -> Joins {
    match v.as_str() {
        Some("moderate") => Joins::Approve,
        Some("confirm_then_moderate") => Joins::Both,
        _ => Joins::Confirm,
    }
}

fn decision(d: Decision) -> &'static str {
    match d {
        Decision::Accept => "accept",
        Decision::Reject => "reject",
        Decision::Discard => "discard",
    }
}

/// Mailman writes UTC without saying so.
fn time(v: &Value) -> Option<i64> {
    let text = v.as_str()?;
    let time = chrono::NaiveDateTime::parse_from_str(text.get(..19)?, "%Y-%m-%dT%H:%M:%S").ok()?;
    Some(time.and_utc().timestamp())
}

fn words(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_owned()
}

fn encoded(text: &str) -> String {
    text.bytes().fold(String::new(), |mut out, b| {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(b.into());
        } else {
            let _ = write!(out, "%{b:02X}");
        }
        out
    })
}

fn form(fields: &[(&str, &str)]) -> String {
    let all: Vec<_> = fields.iter().map(|(name, value)| format!("{name}={}", encoded(value))).collect();
    all.join("&")
}

struct Mailman;

struct Answer {
    status: u16,
    body: Value,
}

impl Answer {
    fn good(self) -> io::Result<Value> {
        match self.status {
            200..300 => Ok(self.body),
            404 => Err(ErrorKind::NotFound.into()),
            // Without the text, which can hold an address.
            n => Err(io::Error::other(format!("Mailman refused with status {n}"))),
        }
    }
}

/// The status and the body of a complete answer.
fn split(answer: &[u8]) -> Option<(u16, &[u8])> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&answer[..end]).ok()?;
    let status = head.split(' ').nth(1)?.parse().ok()?;
    let length = head.lines().filter_map(|l| l.split_once(':')).find(|(n, _)| n.eq_ignore_ascii_case("content-length"));
    let body = &answer[end + 4..];
    let whole = length.is_none_or(|(_, n)| n.trim().parse() == Ok(body.len()));
    whole.then_some((status, body))
}

impl Mailman {
    fn ask(&self, method: &str, path: &str, fields: &[(&str, &str)]) -> io::Result<Answer> {
        let key = std::fs::read_to_string(KEY)?;
        let (path, body) = match method {
            "GET" if !fields.is_empty() => (format!("{path}?{}", form(fields)), String::new()),
            _ => (path.to_owned(), form(fields)),
        };
        let mut stream = UnixStream::connect(SOCKET)?;
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        stream.set_write_timeout(Some(Duration::from_secs(60)))?;
        // Version 1.0, so that the answer comes in one piece and ends with the connection.
        write!(
            stream,
            "{method} /3.1/{path} HTTP/1.0\r\nHost: localhost\r\nAuthorization: Basic {}\r\n\
             Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            base64(format!("panelkeel:{}", key.trim()).as_bytes()),
            body.len()
        )?;
        let mut answer = vec![];
        stream.take(LARGEST_ANSWER).read_to_end(&mut answer)?;
        let (status, body) = split(&answer).ok_or(ErrorKind::InvalidData)?;
        Ok(Answer { status, body: serde_json::from_slice(body).unwrap_or_default() })
    }

    fn change_list(&self, list: &str, change: &Change) -> io::Result<()> {
        let flag = |b: bool| if b { "True" } else { "False" };
        let size = change.largest_post.map(|n| n.to_string());
        let fields = [
            ("display_name", change.title.as_deref()),
            ("description", change.description.as_deref()),
            ("subject_prefix", change.subject_prefix.as_deref()),
            ("advertised", change.advertised.map(flag)),
            ("subscription_policy", change.joins.map(joins)),
            ("default_member_action", change.members_posts.map(posts)),
            ("default_nonmember_action", change.others_posts.map(posts)),
            ("reply_goes_to_list", change.reply_to_list.map(|on| if on { "point_to_list" } else { "no_munging" })),
            ("send_welcome_message", change.welcome.map(flag)),
            ("max_message_size", size.as_deref()),
            ("moderator_password", change.password.as_ref().map(|p| p.0.as_str())),
        ];
        let fields: Vec<_> = fields.into_iter().filter_map(|(name, value)| Some((name, value?))).collect();
        if !fields.is_empty() {
            self.ask("PATCH", &format!("lists/{list}/config"), &fields)?.good()?;
        }
        Ok(())
    }

    /// The program's own number of a member.
    fn member(&self, list: &str, who: Role, address: &str) -> io::Result<Option<String>> {
        let fields = [("list_id", &*id(list)), ("role", role(who)), ("subscriber", address)];
        let found = self.ask("GET", "members/find", &fields)?.good()?;
        let entries = found["entries"].as_array().into_iter().flatten();
        let mut same = entries.filter(|e| e["email"].as_str().is_some_and(|a| a.eq_ignore_ascii_case(address)));
        Ok(same.next().map(|e| words(&e["member_id"])).filter(|m| m.bytes().all(|b| b.is_ascii_alphanumeric())))
    }
}

/// How Mailman names a list in some places.
fn id(list: &str) -> String {
    list.replacen('@', ".", 1)
}

fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for part in bytes.chunks(3) {
        let n = part.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - part.len()));
        for i in 0..4 {
            let letter = LETTERS[(n >> (18 - 6 * i) & 63) as usize];
            out.push(if i <= part.len() { letter.into() } else { '=' });
        }
    }
    out
}

impl Server for Mailman {
    fn installed(&self) -> bool {
        std::path::Path::new(KEY).exists()
    }

    fn run(&self, on: bool) -> io::Result<()> {
        let answers = || self.ask("GET", "system/versions", &[]).and_then(Answer::good).map(drop);
        if on && answers().is_ok() {
            return Ok(());
        }
        // Tests start the program themselves.
        if !std::path::Path::new("/run/systemd/system").exists() {
            return if on { answers() } else { Ok(()) };
        }
        let what = if on { "enable" } else { "disable" };
        let out = Command::new("systemctl").args([what, "--now", "-q", SERVICE]).output()?;
        if !out.status.success() {
            let why = String::from_utf8_lossy(&out.stderr).trim().to_owned();
            return Err(io::Error::other(format!("systemctl {what} {SERVICE} failed: {why}")));
        }
        let start = Instant::now();
        while let Err(e) = if on { answers() } else { Ok(()) } {
            if start.elapsed() > START {
                return Err(e);
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        Ok(())
    }

    fn create(&self, list: &str, owner: &str, settings: &Change) -> io::Result<()> {
        let (_, domain) = list.split_once('@').ok_or(ErrorKind::InvalidInput)?;
        if self.ask("GET", &format!("domains/{domain}"), &[])?.status == 404 {
            self.ask("POST", "domains", &[("mail_host", domain)])?.good()?;
        }
        self.ask("POST", "lists", &[("fqdn_listname", list)])?.good()?;
        let fixed = [
            // Nobody could read an archive here, so none is kept.
            ("archive_policy", "never"),
            // Large mail providers refuse mail that says it comes from elsewhere.
            ("dmarc_mitigate_action", "munge_from"),
            // The sender of a held post is often false, and would get an answer to spam.
            ("respond_to_post_requests", "False"),
            // Members see only their own membership, by mail.
            ("member_roster_visibility", "moderators"),
        ];
        self.ask("PATCH", &format!("lists/{list}/config"), &fixed)?.good()?;
        self.change_list(list, &Change { largest_post: Some(10 << 10), ..Change::default() })?;
        self.change_list(list, settings)?;
        self.add_member(list, Role::Owner, owner, Joining::Silent)?.map_err(io::Error::other)
    }

    fn delete(&self, list: &str) -> io::Result<()> {
        match self.ask("DELETE", &format!("lists/{list}"), &[])?.good() {
            Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        let (_, domain) = list.split_once('@').ok_or(ErrorKind::InvalidInput)?;
        let others = self.ask("GET", &format!("domains/{domain}/lists"), &[])?;
        if others.status == 200 && others.body["total_size"] == 0 {
            self.ask("DELETE", &format!("domains/{domain}"), &[])?.good()?;
        }
        Ok(())
    }

    fn list(&self, list: &str) -> io::Result<List> {
        let about = self.ask("GET", &format!("lists/{list}"), &[])?.good()?;
        let c = self.ask("GET", &format!("lists/{list}/config"), &[])?.good()?;
        Ok(List {
            address: list.into(),
            members: about["member_count"].as_u64().unwrap_or_default(),
            last_post: time(&c["last_post_at"]),
            settings: Some(Settings {
                title: words(&c["display_name"]),
                description: words(&c["description"]),
                subject_prefix: words(&c["subject_prefix"]),
                advertised: c["advertised"] == true,
                joins: joins_of(&c["subscription_policy"]),
                members_posts: posts_of(&c["default_member_action"]).unwrap_or(Posts::Accept),
                others_posts: posts_of(&c["default_nonmember_action"]).unwrap_or(Posts::Hold),
                reply_to_list: c["reply_goes_to_list"] == "point_to_list",
                welcome: c["send_welcome_message"] == true,
                largest_post: c["max_message_size"].as_u64().unwrap_or_default(),
            }),
        })
    }

    fn change(&self, list: &str, settings: &Change) -> io::Result<()> {
        self.change_list(list, settings)
    }

    fn members(&self, list: &str, who: Role, search: &str, page: u32, count: u32) -> io::Result<(u64, Vec<Member>)> {
        let (id, pattern) = (id(list), format!("*{search}*"));
        let (page, count) = (page.to_string(), count.to_string());
        let mut fields = vec![("list_id", &*id), ("role", role(who)), ("page", &*page), ("count", &*count)];
        if !search.is_empty() {
            fields.push(("subscriber", &pattern));
        }
        let found = self.ask("GET", "members/find", &fields)?.good()?;
        let stopped = [("list_id", &*id), ("role", role(who)), ("delivery_status", "by_bounces")];
        let stopped = self.ask("GET", "members/find", &stopped)?.good()?;
        let stopped: Vec<_> =
            stopped["entries"].as_array().into_iter().flatten().map(|e| words(&e["member_id"])).collect();
        let member = |e: &Value| Member {
            address: words(&e["email"]),
            posts: posts_of(&e["moderation_action"]),
            stopped: stopped.contains(&words(&e["member_id"])),
        };
        let members = found["entries"].as_array().into_iter().flatten().map(member).collect();
        Ok((found["total_size"].as_u64().unwrap_or_default(), members))
    }

    fn has_member(&self, list: &str, who: Role, address: &str) -> io::Result<bool> {
        Ok(self.member(list, who, address)?.is_some())
    }

    fn has_password(&self, list: &str) -> io::Result<bool> {
        let c = self.ask("GET", &format!("lists/{list}/config/moderator_password"), &[])?.good()?;
        Ok(c["moderator_password"].as_str().is_some_and(|p| !p.is_empty()))
    }

    fn add_member(&self, list: &str, who: Role, address: &str, how: Joining) -> io::Result<Result<(), String>> {
        let id = id(list);
        let mut fields = vec![("list_id", &*id), ("subscriber", address), ("role", role(who))];
        if who == Role::Member {
            fields.push(("send_welcome_message", if how == Joining::Silent { "False" } else { "True" }));
            match how {
                Joining::Invite => fields.push(("invitation", "True")),
                _ => fields.extend(["pre_verified", "pre_confirmed", "pre_approved"].map(|n| (n, "True"))),
            }
        } else if self.member(list, who, address)?.is_some() {
            return Ok(Err("This address is an owner already.".into()));
        }
        // No names: Mailman keeps one per address for all lists, so other accounts would see them.
        match self.ask("POST", "members", &fields)?.status {
            200..300 => Ok(Ok(())),
            409 => Ok(Err("This address is on the list already, or was invited.".into())),
            400 => Ok(Err("The mailing list program does not accept this address.".into())),
            n => Err(io::Error::other(format!("Mailman refused a member with status {n}"))),
        }
    }

    fn remove_member(&self, list: &str, who: Role, address: &str) -> io::Result<bool> {
        let Some(member) = self.member(list, who, address)? else { return Ok(false) };
        let fields: &[_] = match who {
            Role::Member => &[("pre_confirmed", "True"), ("pre_approved", "True")],
            Role::Owner => &[],
        };
        self.ask("DELETE", &format!("members/{member}"), fields)?.good()?;
        Ok(true)
    }

    fn set_member(&self, list: &str, address: &str, change: MemberChange) -> io::Result<bool> {
        let Some(member) = self.member(list, Role::Member, address)? else { return Ok(false) };
        let (place, field) = match change {
            MemberChange::Posts(p) => ("", ("moderation_action", p.map_or("", posts))),
            MemberChange::Resume => ("/preferences", ("delivery_status", "enabled")),
        };
        self.ask("PATCH", &format!("members/{member}{place}"), &[field])?.good()?;
        Ok(true)
    }

    fn waiting(&self, list: &str) -> io::Result<Reply> {
        let count = self.ask("GET", &format!("lists/{list}/held/count"), &[])?.good()?;
        let total = count["count"].as_u64().unwrap_or_default();
        let mut found = vec![];
        for n in 1..=total.min(SHOWN_POSTS) {
            // One by one, because each comes with its whole text.
            let page = [("count", "1"), ("page", &*n.to_string())];
            let held = self.ask("GET", &format!("lists/{list}/held"), &page)?.good()?;
            for e in held["entries"].as_array().into_iter().flatten() {
                let text = words(&e["msg"]);
                let end = (0..=text.len().min(SHOWN)).rev().find(|i| text.is_char_boundary(*i)).unwrap_or(0);
                found.push(Post {
                    id: e["request_id"].as_u64().unwrap_or_default(),
                    sender: words(&e["sender"]),
                    subject: words(&e["subject"]),
                    reason: words(&e["reason"]),
                    at: time(&e["hold_date"]).unwrap_or_default(),
                    text: text[..end].to_owned(),
                });
            }
        }
        let people = self.ask("GET", &format!("lists/{list}/requests"), &[("token_owner", "moderator")])?.good()?;
        let applicants = people["entries"].as_array().into_iter().flatten();
        let applicants = applicants.map(|e| Applicant {
            token: words(&e["token"]),
            address: words(&e["email"]),
            at: time(&e["when"]).unwrap_or_default(),
        });
        Ok(Reply::Waiting { posts: found, total, applicants: applicants.collect() })
    }

    fn decide_post(&self, list: &str, id: u64, d: Decision) -> io::Result<()> {
        self.ask("POST", &format!("lists/{list}/held/{id}"), &[("action", decision(d))])?.good().map(drop)
    }

    fn decide_member(&self, list: &str, token: &str, d: Decision) -> io::Result<()> {
        // Mailman would take the token of another list too.
        let people = self.ask("GET", &format!("lists/{list}/requests"), &[("token_owner", "moderator")])?.good()?;
        let known = people["entries"].as_array().into_iter().flatten().any(|e| e["token"].as_str() == Some(token));
        if !known || !token.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(ErrorKind::NotFound.into());
        }
        self.ask("POST", &format!("lists/{list}/requests/{token}"), &[("action", decision(d))])?.good().map(drop)
    }
}

impl System for Linux {
    fn lists(&self) -> Arc<dyn Server> {
        Arc::new(Mailman)
    }
}

/// A list program in memory.
#[derive(Default, Clone)]
pub struct Fake(pub Arc<Mutex<FakeLists>>);

#[derive(Default)]
pub struct FakeLists {
    pub missing: bool,
    pub fail: bool,
    pub running: bool,
    pub lists: BTreeMap<String, FakeList>,
}

pub struct FakeList {
    pub settings: Settings,
    pub password: Option<String>,
    pub people: Vec<(Role, Member)>,
    pub waiting: Vec<Post>,
    pub applicants: Vec<Applicant>,
}

impl Fake {
    fn with<T>(&self, list: &str, f: impl FnOnce(&mut FakeList) -> T) -> io::Result<T> {
        let mut all = self.0.lock().unwrap();
        if all.fail || !all.running {
            return Err(io::Error::other("told to fail"));
        }
        all.lists.get_mut(list).map(f).ok_or(ErrorKind::NotFound.into())
    }
}

impl Server for Fake {
    fn installed(&self) -> bool {
        !self.0.lock().unwrap().missing
    }
    fn run(&self, on: bool) -> io::Result<()> {
        self.0.lock().unwrap().running = on;
        Ok(())
    }
    fn create(&self, list: &str, owner: &str, settings: &Change) -> io::Result<()> {
        let fresh = FakeList {
            settings: Settings {
                title: String::new(),
                description: String::new(),
                subject_prefix: String::new(),
                advertised: true,
                joins: Joins::Confirm,
                members_posts: Posts::Accept,
                others_posts: Posts::Hold,
                reply_to_list: false,
                welcome: true,
                largest_post: 10 << 10,
            },
            password: None,
            people: vec![],
            waiting: vec![],
            applicants: vec![],
        };
        {
            let mut all = self.0.lock().unwrap();
            if all.fail || all.lists.insert(list.into(), fresh).is_some() {
                return Err(io::Error::other("told to fail"));
            }
        }
        self.change(list, settings)?;
        self.add_member(list, Role::Owner, owner, Joining::Silent)?.map_err(io::Error::other)
    }
    fn delete(&self, list: &str) -> io::Result<()> {
        let mut all = self.0.lock().unwrap();
        if all.fail {
            return Err(io::Error::other("told to fail"));
        }
        all.lists.remove(list);
        Ok(())
    }
    fn list(&self, list: &str) -> io::Result<List> {
        self.with(list, |l| List {
            address: list.into(),
            members: l.people.iter().filter(|(r, _)| *r == Role::Member).count() as u64,
            last_post: None,
            settings: Some(l.settings.clone()),
        })
    }
    fn change(&self, list: &str, c: &Change) -> io::Result<()> {
        fn set<T: Clone>(to: &mut T, from: &Option<T>) {
            if let Some(v) = from {
                *to = v.clone();
            }
        }
        self.with(list, |l| {
            let s = &mut l.settings;
            set(&mut s.title, &c.title);
            set(&mut s.description, &c.description);
            set(&mut s.subject_prefix, &c.subject_prefix);
            set(&mut s.advertised, &c.advertised);
            set(&mut s.joins, &c.joins);
            set(&mut s.members_posts, &c.members_posts);
            set(&mut s.others_posts, &c.others_posts);
            set(&mut s.reply_to_list, &c.reply_to_list);
            set(&mut s.welcome, &c.welcome);
            set(&mut s.largest_post, &c.largest_post);
            if let Some(p) = &c.password {
                l.password = Some(p.0.clone());
            }
        })
    }
    fn members(&self, list: &str, role: Role, search: &str, page: u32, count: u32) -> io::Result<(u64, Vec<Member>)> {
        self.with(list, |l| {
            let all: Vec<_> =
                l.people.iter().filter(|(r, m)| *r == role && m.address.contains(search)).map(|p| &p.1).collect();
            let skip = (page as usize - 1) * count as usize;
            (all.len() as u64, all.into_iter().skip(skip).take(count as usize).cloned().collect())
        })
    }
    fn has_member(&self, list: &str, role: Role, address: &str) -> io::Result<bool> {
        self.with(list, |l| l.people.iter().any(|(r, m)| *r == role && m.address == address))
    }
    fn has_password(&self, list: &str) -> io::Result<bool> {
        self.with(list, |l| l.password.is_some())
    }
    fn add_member(&self, list: &str, role: Role, address: &str, how: Joining) -> io::Result<Result<(), String>> {
        self.with(list, |l| {
            if l.people.iter().any(|(r, m)| *r == role && m.address == address) {
                return Err("This address is on the list already, or was invited.".into());
            }
            if how != Joining::Invite {
                l.people.push((role, Member { address: address.into(), posts: None, stopped: false }));
            }
            Ok(())
        })
    }
    fn remove_member(&self, list: &str, role: Role, address: &str) -> io::Result<bool> {
        self.with(list, |l| {
            let before = l.people.len();
            l.people.retain(|(r, m)| *r != role || m.address != address);
            l.people.len() < before
        })
    }
    fn set_member(&self, list: &str, address: &str, change: MemberChange) -> io::Result<bool> {
        self.with(list, |l| {
            let Some((_, m)) = l.people.iter_mut().find(|(r, m)| *r == Role::Member && m.address == address) else {
                return false;
            };
            match change {
                MemberChange::Posts(p) => m.posts = p,
                MemberChange::Resume => m.stopped = false,
            }
            true
        })
    }
    fn waiting(&self, list: &str) -> io::Result<Reply> {
        self.with(list, |l| Reply::Waiting {
            total: l.waiting.len() as u64,
            posts: l.waiting.clone(),
            applicants: l.applicants.clone(),
        })
    }
    fn decide_post(&self, list: &str, id: u64, _: Decision) -> io::Result<()> {
        self.with(list, |l| {
            let at = l.waiting.iter().position(|p| p.id == id).ok_or(ErrorKind::NotFound)?;
            l.waiting.remove(at);
            Ok(())
        })?
    }
    fn decide_member(&self, list: &str, token: &str, _: Decision) -> io::Result<()> {
        self.with(list, |l| {
            let at = l.applicants.iter().position(|p| p.token == token).ok_or(ErrorKind::NotFound)?;
            l.applicants.remove(at);
            Ok(())
        })?
    }
}

impl System for FakeSystem {
    fn lists(&self) -> Arc<dyn Server> {
        Arc::new(self.lists.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_answers() {
        assert_eq!(form(&[("a", "x@y.z"), ("b", "ä &=\r\n")]), "a=x%40y.z&b=%C3%A4%20%26%3D%0D%0A");
        for (plain, coded) in [("", ""), ("a", "YQ=="), ("ab", "YWI="), ("abc", "YWJj"), ("a:\u{ff}", "YTrDvw==")] {
            assert_eq!(base64(plain.as_bytes()), coded);
        }
        let answer = b"HTTP/1.1 404 Not Found\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(split(answer), Some((404, &b"{}"[..])));
        assert_eq!(split(&answer[..answer.len() - 1]), None, "cut off");
        assert_eq!(time(&"2026-12-23T18:49:33.330220".into()), Some(1_798_051_773));
        assert_eq!(id("a.b@c.d"), "a.b.c.d");
    }
}
