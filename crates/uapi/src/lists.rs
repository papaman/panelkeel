//! Mailing lists: their functions of UAPI `Email`, and our own `PanelKeelLists`,
//! because the published functions know neither members nor posts.

use crate::mail::{fits, overview, pattern};
use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::files::{self, Content, Work};
use panelkeel_proto::lists::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

pub const LISTS: &[(&str, Handler)] = &[
    ("add_members", add_members),
    ("change_list", change_list),
    ("create_list", create_list),
    ("decide_applicant", decide_applicant),
    ("decide_post", decide_post),
    ("list_lists", list_lists),
    ("list_members", list_members),
    ("list_waiting", list_waiting),
    ("remove_member", remove_member),
    ("set_member", set_member),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Lists(op))? {
        AnyReply::Lists(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Handled {
    match call(c, op)? {
        Reply::Done => Ok(Value::Null),
        _ => Err(unexpected()),
    }
}

fn change(c: &Ctx, settings: Change) -> Handled {
    done(c, Op::Change { account: c.user.into(), list: c.params.required("list")?.into(), settings })
}

fn lists(c: &Ctx) -> Result<Vec<List>, Stop> {
    match call(c, Op::List { account: c.user.into() })? {
        Reply::Lists(l) => Ok(l),
        _ => Err(unexpected()),
    }
}

// ---- Email ----

pub fn add_list(c: &Ctx) -> Handled {
    let p = c.params;
    let (name, domain) = (p.required("list")?, p.required("domain")?);
    if name.contains('@') {
        return Err("“list” is the name before the “@”.".into());
    }
    if p.flag("rebuildonly")? == Some(true) {
        return Err("This server keeps no files of lists that could be built again.".into());
    }
    let password = Some(Secret(p.required("password")?.into()));
    // Undocumented what else belongs to a private list: that it is not shown, and that joining needs permission.
    let settings = match p.flag("private")? {
        Some(true) => Change { password, advertised: Some(false), joins: Some(Joins::Both), ..Change::default() },
        _ => Change { password, ..Change::default() },
    };
    done(c, Op::Create { account: c.user.into(), list: format!("{name}@{domain}"), settings })
}

pub fn delete_list(c: &Ctx) -> Handled {
    done(c, Op::Delete { account: c.user.into(), list: c.params.required("list")?.into() })
}

pub fn count_lists(c: &Ctx) -> Handled {
    match call(c, Op::Names { account: c.user.into() })? {
        Reply::Names(n) => Ok(json!(n.len())),
        _ => Err(unexpected()),
    }
}

/// Without archives, a list takes no room worth a number.
pub fn total_disk_usage(c: &Ctx) -> Handled {
    count_lists(c).map(|_| json!(0))
}

pub fn passwd_list(c: &Ctx) -> Handled {
    let password = Some(Secret(c.params.required("password")?.into()));
    change(c, Change { password, ..Change::default() })
}

pub fn set_list_privacy_options(c: &Ctx) -> Handled {
    let flag = |key| c.params.flag(key)?.ok_or_else(|| format!("The “{key}” parameter is required."));
    let (advertised, private) = (flag("advertised")?, flag("archive_private")?);
    let joins = match c.params.required("subscribe_policy")? {
        "1" => Joins::Confirm,
        "2" => Joins::Approve,
        "3" => Joins::Both,
        _ => return Err("“subscribe_policy” must be 1, 2 or 3.".into()),
    };
    let done = change(c, Change { advertised: Some(advertised), joins: Some(joins), ..Change::default() })?;
    if !private {
        c.warn("“archive_private” had no effect, because lists have no archive.");
    }
    Ok(done)
}

pub fn list_mailing_lists(c: &Ctx) -> Handled {
    let (pattern, domain) = (pattern(c)?, c.params.text("domain").map(str::to_ascii_lowercase));
    let host = overview(c)?.host;
    let wanted = |l: &&List| {
        let at = l.address.rsplit_once('@').map(|(_, d)| d);
        fits(&pattern, &[&l.address]) && domain.as_deref().is_none_or(|d| at == Some(d))
    };
    let row = |l: &List| {
        let Some(s) = &l.settings else {
            c.warn(format!("The settings of “{}” are lost. Delete it and create it again.", l.address));
            return None;
        };
        let (name, at) = l.address.split_once('@').unwrap_or_default();
        Some(json!({
            // Undocumented when a list counts as private: what `private` in `add_list` sets.
            "accesstype": if !s.advertised && s.joins != Joins::Confirm { "private" } else { "public" },
            "advertised": s.advertised as u8,
            // There is none that anybody could read.
            "archive_private": 1,
            "desthost": host,
            "diskused": 0,
            "humandiskused": "0 bytes",
            "list": l.address,
            // Undocumented: the address that reaches the owners.
            "listadmin": format!("{name}-owner@{at}"),
            "listid": format!("{name}_{at}"),
            "subscribe_policy": match s.joins { Joins::Confirm => 1, Joins::Approve => 2, Joins::Both => 3 },
        }))
    };
    Ok(lists(c)?.iter().filter(wanted).filter_map(row).collect())
}

// ---- mailboxes that look after a list in webmail ----

fn delegates_of(c: &Ctx, op: Op) -> Result<Vec<String>, Stop> {
    match call(c, op)? {
        Reply::Names(names) => Ok(names),
        _ => Err(unexpected()),
    }
}

/// Documented as an object that has the metadata inside.
fn delegates_answer(names: Vec<String>) -> Value {
    json!({ "delegates": names, "metadata": { "transformed": 1 } })
}

/// Undocumented how several are written: with commas, or as `delegates-1` and so on.
fn change_delegates(c: &Ctx, add: bool) -> Handled {
    let sent = c.params.list("delegates");
    let names: Vec<String> =
        sent.iter().flat_map(|t| t.split(',')).map(str::trim).filter(|t| !t.is_empty()).map(Into::into).collect();
    if names.is_empty() {
        return Err("The “delegates” parameter is required.".into());
    }
    let (add, remove) = if add { (names, vec![]) } else { (vec![], names) };
    let list = c.params.required("list")?.into();
    delegates_of(c, Op::ChangeDelegates { account: c.user.into(), list, add, remove }).map(delegates_answer)
}

pub fn add_mailman_delegates(c: &Ctx) -> Handled {
    change_delegates(c, true)
}

pub fn remove_mailman_delegates(c: &Ctx) -> Handled {
    change_delegates(c, false)
}

pub fn get_mailman_delegates(c: &Ctx) -> Handled {
    let list = c.params.required("list")?.into();
    delegates_of(c, Op::Delegates { account: c.user.into(), list }).map(delegates_answer)
}

pub fn has_delegated_mailman_lists(c: &Ctx) -> Handled {
    let who = c.params.required("delegate")?;
    for list in delegates_of(c, Op::Names { account: c.user.into() })? {
        let names = delegates_of(c, Op::Delegates { account: c.user.into(), list })?;
        if names.iter().any(|n| n.eq_ignore_ascii_case(who)) {
            return Ok(json!(1));
        }
    }
    Ok(json!(0))
}

/// Mailman has no web pages here that such a password could open.
pub fn generate_mailman_otp(c: &Ctx) -> Handled {
    let list = c.params.required("list")?.to_ascii_lowercase();
    if !delegates_of(c, Op::Names { account: c.user.into() })?.contains(&list) {
        return Err("There is no such mailing list.".into());
    }
    Err("Mailing lists have no web pages of their own here, so there is nothing that a one-time password would open. \
         Lists are managed in the panel and in webmail."
        .into())
}

/// Undocumented: the file, and the answer. Here a new file in the home directory, which only the account can read.
pub fn export_lists(c: &Ctx) -> Handled {
    let mut all = vec![];
    for list in lists(c)? {
        let everybody = |role| -> Result<Vec<Member>, Stop> {
            let (mut found, mut page) = (vec![], 1);
            loop {
                let (account, list, search) = (c.user.into(), list.address.clone(), String::new());
                let op = Op::Members { account, list, role, search, page, count: 100 };
                let Reply::Members { total, members } = call(c, op)? else { return Err(unexpected()) };
                let last = members.is_empty();
                found.extend(members);
                if last || found.len() as u64 >= total {
                    return Ok(found);
                }
                page += 1;
            }
        };
        // A list that lost its settings has no members either.
        let (members, owners) = match list.settings {
            Some(_) => (everybody(Role::Member)?, everybody(Role::Owner)?),
            None => (vec![], vec![]),
        };
        let owners: Vec<_> = owners.into_iter().map(|m| m.address).collect();
        all.push(json!({ "list": list.address, "settings": list.settings, "owners": owners, "members": members }));
    }
    let count = all.len();
    let text = serde_json::to_vec_pretty(&json!({ "lists": all })).map_err(|e| e.to_string())?;
    let name = format!("mailing-lists-{}.json", chrono::Utc::now().format("%Y-%m-%d-%H%M%S"));
    let (dir, content) = (crate::fileman::home(c)?, Content(text));
    let made = crate::fileman::work(c, Work::MakeFile { dir, name, mode: Some(0o600), content })?;
    let files::Reply::Entry(made) = made else { return Err(unexpected()) };
    Ok(json!({ "file": format!("{}/{}", made.dir, made.name), "lists": count }))
}

// ---- PanelKeelLists ----

/// One of the words that the type knows.
fn word<T: DeserializeOwned>(c: &Ctx, key: &str) -> Result<Option<T>, Stop> {
    let Some(text) = c.params.text(key) else { return Ok(None) };
    let known = serde_json::from_value(json!(text));
    known.map(Some).map_err(|_| format!("“{}” is not possible in “{key}”.", text.escape_debug()).into())
}

fn needed<T: DeserializeOwned>(c: &Ctx, key: &str) -> Result<T, Stop> {
    word(c, key)?.ok_or_else(|| format!("The “{key}” parameter is required.").into())
}

fn number<T: std::str::FromStr>(c: &Ctx, key: &str) -> Result<Option<T>, Stop> {
    let read = |t: &str| t.parse().map_err(|_| format!("“{key}” must be a whole number.").into());
    c.params.text(key).map(read).transpose()
}

fn settings(c: &Ctx) -> Result<Change, Stop> {
    let p = c.params;
    // An empty text is an answer here.
    let text = |key| p.get(key).map(str::to_owned);
    Ok(Change {
        title: text("title"),
        description: text("description"),
        subject_prefix: text("subject_prefix"),
        advertised: p.flag("advertised")?,
        joins: word(c, "joins")?,
        members_posts: word(c, "members_posts")?,
        others_posts: word(c, "others_posts")?,
        reply_to_list: p.flag("reply_to_list")?,
        welcome: p.flag("welcome")?,
        largest_post: number(c, "largest_post")?,
        password: p.text("password").map(|t| Secret(t.into())),
    })
}

fn create_list(c: &Ctx) -> Handled {
    done(c, Op::Create { account: c.user.into(), list: c.params.required("list")?.into(), settings: settings(c)? })
}

fn change_list(c: &Ctx) -> Handled {
    change(c, settings(c)?)
}

fn list_lists(c: &Ctx) -> Handled {
    let row = |l: List| {
        let settings = l.settings.map(|s| {
            json!({
                "title": s.title,
                "description": s.description,
                "subject_prefix": s.subject_prefix.trim_end(),
                "advertised": s.advertised as u8,
                "joins": s.joins,
                "members_posts": s.members_posts,
                "others_posts": s.others_posts,
                "reply_to_list": s.reply_to_list as u8,
                "welcome": s.welcome as u8,
                "largest_post": s.largest_post,
            })
        });
        json!({ "list": l.address, "members": l.members, "last_post": l.last_post, "settings": settings })
    };
    Ok(lists(c)?.into_iter().map(row).collect())
}

fn list_members(c: &Ctx) -> Handled {
    let p = c.params;
    let op = Op::Members {
        account: c.user.into(),
        list: p.required("list")?.into(),
        role: word(c, "role")?.unwrap_or(Role::Member),
        search: p.text("search").unwrap_or_default().into(),
        page: number(c, "page")?.unwrap_or(1),
        count: number(c, "count")?.unwrap_or(100),
    };
    let Reply::Members { total, members } = call(c, op)? else { return Err(unexpected()) };
    let row = |m: &Member| json!({ "address": m.address, "posts": m.posts, "stopped": m.stopped as u8 });
    Ok(json!({ "total": total, "members": members.iter().map(row).collect::<Value>() }))
}

fn add_members(c: &Ctx) -> Handled {
    let role = word(c, "role")?.unwrap_or(Role::Member);
    let op = Op::AddMembers {
        account: c.user.into(),
        list: c.params.required("list")?.into(),
        role,
        addresses: c.params.list("address"),
        how: if role == Role::Owner { word(c, "how")?.unwrap_or(Joining::Silent) } else { needed(c, "how")? },
    };
    let Reply::Refused(refused) = call(c, op)? else { return Err(unexpected()) };
    let row = |(address, reason): &(String, String)| json!({ "address": address, "reason": reason });
    Ok(json!({ "refused": refused.iter().map(row).collect::<Value>() }))
}

fn remove_member(c: &Ctx) -> Handled {
    let p = c.params;
    let role = word(c, "role")?.unwrap_or(Role::Member);
    let (list, address) = (p.required("list")?.into(), p.required("address")?.into());
    done(c, Op::RemoveMember { account: c.user.into(), list, role, address })
}

fn set_member(c: &Ctx) -> Handled {
    let p = c.params;
    let change = match (p.text("posts"), p.flag("resume")?) {
        (Some(_), Some(true)) => return Err("Use only one of “posts” and “resume”.".into()),
        (Some("default"), _) => MemberChange::Posts(None),
        (Some(_), _) => MemberChange::Posts(word(c, "posts")?),
        (None, Some(true)) => MemberChange::Resume,
        (None, _) => return Err("“posts” or “resume” is required.".into()),
    };
    let (list, address) = (p.required("list")?.into(), p.required("address")?.into());
    done(c, Op::SetMember { account: c.user.into(), list, address, change })
}

fn list_waiting(c: &Ctx) -> Handled {
    let op = Op::Waiting { account: c.user.into(), list: c.params.required("list")?.into() };
    let Reply::Waiting { posts, total, applicants } = call(c, op)? else { return Err(unexpected()) };
    Ok(json!({ "total": total, "posts": posts, "applicants": applicants }))
}

fn decide_post(c: &Ctx) -> Handled {
    let list = c.params.required("list")?.into();
    let id = number(c, "id")?.ok_or("The “id” parameter is required.")?;
    done(c, Op::DecidePost { account: c.user.into(), list, id, decision: needed(c, "decision")? })
}

fn decide_applicant(c: &Ctx) -> Handled {
    let p = c.params;
    let (list, token) = (p.required("list")?.into(), p.required("token")?.into());
    done(c, Op::DecideMember { account: c.user.into(), list, token, decision: needed(c, "decision")? })
}
