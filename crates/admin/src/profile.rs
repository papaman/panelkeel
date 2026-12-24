//! Server functions (API 1) for what this server does.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::profile::*;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("get_available_profiles", available),
    ("get_current_profile", current),
    ("is_role_enabled", is_enabled),
    ("panelkeel_profile_losses", losses),
    ("panelkeel_profile_progress", progress),
    ("start_profile_activation", activate),
];

/// The published names. This server keeps no databases of others, so what is needed to
/// use a kind of database comes and goes with it.
const ROLES: &[(&str, Role, &str, &str)] = &[
    (
        "CalendarContact",
        Role::Calendars,
        "Calendars and contacts",
        "Calendars and address books on phones and computers.",
    ),
    ("DNS", Role::Dns, "DNS", "Zones of domains, and the name server that answers for them."),
    ("FileStorage", Role::Files, "File storage", "The file manager, SSH and Git repositories."),
    ("FTP", Role::Ftp, "FTP", "Files over FTP."),
    ("MailLocal", Role::LocalMail, "Local mail", "Mail between programs and mailboxes on this server."),
    ("MailReceive", Role::ReceiveMail, "Receive mail", "Mail from other servers, mailboxes and mailing lists."),
    ("MailRelay", Role::RelayMail, "Relay mail", "Holds the mail of domains that name this server as a backup."),
    ("MailSend", Role::SendMail, "Send mail", "Mail to other servers."),
    ("MySQL", Role::MySql, "MySQL", "Databases of MySQL or MariaDB."),
    ("MySQLClient", Role::MySql, "MySQL client", "The tools that work with databases of MySQL or MariaDB."),
    ("Postgres", Role::PostgreSql, "PostgreSQL", "Databases of PostgreSQL."),
    ("PostgresClient", Role::PostgreSql, "PostgreSQL client", "The tools that work with databases of PostgreSQL."),
    ("SpamFilter", Role::SpamFilter, "Spam filter", "Finds spam in incoming mail."),
    ("WebDisk", Role::WebDisk, "Web disk", "The home directory as a drive on another computer."),
    ("Webmail", Role::Webmail, "Webmail", "Mailboxes in a browser."),
    ("WebServer", Role::WebServer, "Web server", "Websites, their statistics and PHP."),
];

const PROFILES: [(Profile, &str, &str, &str); 4] = [
    (Profile::Standard, "STANDARD", "Standard", "Everything that this panel does."),
    (Profile::Mail, "MAILNODE", "Mail", "Only what mail needs."),
    (Profile::Dns, "DNSNODE", "DNS", "Only answers questions about domains."),
    (Profile::Database, "DATABASENODE", "Database", "Only databases. This profile is new and little tried."),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Profile(op))? {
        panelkeel_proto::Reply::Profile(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn roles(wanted: impl Fn(Role) -> bool) -> Vec<Value> {
    let chosen = ROLES.iter().filter(|(_, role, ..)| wanted(*role));
    chosen.map(|(module, _, name, about)| json!({ "module": module, "name": name, "description": about })).collect()
}

fn describe(profile: Profile, on: impl Fn(Role) -> bool, off: impl Fn(Role) -> bool) -> Value {
    let (_, code, name, about) = PROFILES.iter().find(|(p, ..)| *p == profile).unwrap_or(&PROFILES[0]);
    json!({
        "code": code, "name": name, "description": about, "experimental": (profile == Profile::Database) as u8,
        "enabled_roles": roles(on), "disabled_roles": roles(off),
        "optional_roles": roles(|r| profile.part(r) == Part::Optional),
    })
}

/// The profile, and the roles that are off or not installed.
fn read(c: &Ctx) -> Result<(Profile, BTreeSet<Role>), Stop> {
    match call(c, Op::Read)? {
        Reply::Current { profile, mut off, missing } => {
            off.extend(missing);
            Ok((profile, off))
        }
        _ => Err(unexpected()),
    }
}

fn available(c: &Ctx) -> Handled {
    read(c)?;
    let is = |profile: Profile, part| move |r| profile.part(r) == part;
    let all = Profile::ALL.map(|p| describe(p, is(p, Part::On), is(p, Part::Off)));
    data(json!({ "profiles": all }))
}

/// Undocumented where an optional role is when it is on. Here the first two lists say what is on
/// and off now, and the third repeats those that the administrator can choose.
fn current(c: &Ctx) -> Handled {
    let (profile, off) = read(c)?;
    data(describe(profile, |r| !off.contains(&r), |r| off.contains(&r)))
}

fn role(name: &str) -> Result<Role, Stop> {
    let known = ROLES.iter().find(|(module, ..)| *module == name);
    known.map(|(_, role, ..)| *role).ok_or_else(|| format!("There is no role “{name}”. Capital letters count.").into())
}

fn is_enabled(c: &Ctx) -> Handled {
    let role = role(c.params.required("role")?)?;
    let (_, off) = read(c)?;
    data(json!({ "enabled": !off.contains(&role) as u8 }))
}

/// The profile and the wanted ones of its optional roles.
fn choice(c: &Ctx) -> Result<(Profile, BTreeMap<Role, bool>), Stop> {
    let code = c.params.required("code")?;
    let (profile, ..) = PROFILES
        .iter()
        .find(|(_, known, ..)| *known == code)
        .ok_or("“code” must be “STANDARD”, “MAILNODE”, “DNSNODE” or “DATABASENODE”.")?;
    let mut optional = BTreeMap::new();
    if let Some(text) = c.params.text("optional") {
        let bad = "“optional” must be a JSON object such as {\"SpamFilter\":1}.";
        let given: BTreeMap<String, Value> = serde_json::from_str(text).map_err(|_| bad)?;
        for (name, wanted) in given {
            let wanted = match &wanted {
                Value::Bool(b) => *b,
                other if *other == 1 || *other == "1" => true,
                other if *other == 0 || *other == "0" => false,
                _ => return Err(bad.into()),
            };
            if optional.insert(role(&name)?, wanted).is_some_and(|before| before != wanted) {
                return Err(format!("“{name}” goes together with another role here. Give both the same value.").into());
            }
        }
    }
    Ok((*profile, optional))
}

fn activate(c: &Ctx) -> Handled {
    let (profile, optional) = choice(c)?;
    match call(c, Op::Activate { profile, optional })? {
        Reply::Started(id) => data(json!({ "log_id": id })),
        _ => Err(unexpected()),
    }
}

fn losses(c: &Ctx) -> Handled {
    let (profile, optional) = choice(c)?;
    let Reply::Losses(all) = call(c, Op::Losses { profile, optional })? else { return Err(unexpected()) };
    let row = |l: Loss| {
        let (module, _, name, _) = ROLES.iter().find(|(_, role, ..)| *role == l.role).unwrap_or(&ROLES[0]);
        json!({ "module": module, "name": name, "accounts": l.accounts })
    };
    data(json!({ "losses": all.into_iter().map(row).collect::<Vec<_>>() }))
}

fn progress(c: &Ctx) -> Handled {
    match call(c, Op::Progress { id: c.params.text("log_id").map(Into::into) })? {
        Reply::Progress { id, lines, running, problem } => {
            data(json!({ "log_id": id, "lines": lines, "running": running as u8, "problem": problem }))
        }
        _ => Err(unexpected()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_and_functions_use_the_same_names() {
        for role in Role::ALL {
            let here: Vec<&str> = ROLES.iter().filter(|(_, r, ..)| *r == role).map(|(module, ..)| *module).collect();
            assert_eq!(here, role.modules());
        }
    }
}
