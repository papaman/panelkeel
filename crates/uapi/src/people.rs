//! UAPI `Team`, `TeamRoles` and `UserManager`: the further users of an account.

use crate::{Ctx, Handled, Handler, Stop, account, unexpected};
use panelkeel_proto::mail::Quota;
use panelkeel_proto::people::{Change, Expiry, Logins, Member, Op, Own, Reply, Role, Service, Services, User};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret};
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

pub const TEAM: &[(&str, Handler)] = &[
    ("add_roles", |c| {
        let add_roles = roles(c, "role")?.ok_or("The “role” parameter is missing.")?;
        change(c, Change { add_roles, ..Change::default() })
    }),
    ("add_team_user", add_member),
    ("cancel_expire", |c| change(c, Change { expires: Some(Expiry::Never), ..Change::default() })),
    ("edit_team_user", |c| {
        let date = match c.params.text("set_expire") {
            Some(text) => Some(Expiry::At(date(text)?)),
            None => None,
        };
        let new = Change {
            contact: c.params.get("email1").map(Into::into),
            second_contact: c.params.get("email2").map(Into::into),
            roles: roles(c, "set_role")?,
            add_roles: roles(c, "add_role")?.unwrap_or_default(),
            remove_roles: roles(c, "remove_role")?.unwrap_or_default(),
            notes: c.params.get("notes").map(Into::into),
            locale: None,
            expires: date,
            expire_reason: c.params.get("expire_reason").map(Into::into),
            password: c.params.text("password").map(|p| Secret(p.into())),
            services: services(c)?,
        };
        change(c, new)
    }),
    ("get_team_users_with_roles_count", |c| {
        let (most, used, _) = team(c)?;
        Ok(json!({ "max": most, "used": used }))
    }),
    ("list_team", list_team),
    ("password_reset_request", |c| {
        ask(c, Op::SendLink { account: c.user.into(), login: c.params.required("user")?.into() }).map(|_| Value::Null)
    }),
    ("reinstate_team_user", |c| suspend(c, None)),
    ("remove_roles", |c| {
        let remove_roles = roles(c, "role")?.ok_or("The “role” parameter is missing.")?;
        change(c, Change { remove_roles, ..Change::default() })
    }),
    ("remove_team_user", |c| {
        ask(c, Op::RemoveMember { account: c.user.into(), name: c.params.required("user")?.into() })
            .map(|_| Value::Null)
    }),
    ("set_contact_email", |c| {
        let text = |name: &str| c.params.get(name).map(str::to_owned);
        let (contact, second_contact) = (text("email1"), text("email2"));
        if contact.is_none() && second_contact.is_none() {
            return Err("Give “email1”, “email2”, or both.".into());
        }
        change(c, Change { contact, second_contact, ..Change::default() })
    }),
    ("set_expire", |c| {
        let at = date(c.params.required("date")?)?;
        let expire_reason = c.params.text("reason").map(Into::into);
        change(c, Change { expires: Some(Expiry::At(at)), expire_reason, ..Change::default() })?;
        Ok(json!(at))
    }),
    ("set_locale", |c| change(c, Change { locale: Some(c.params.required("locale")?.into()), ..Change::default() })),
    ("set_notes", |c| {
        let notes = c.params.get("notes").ok_or("The “notes” parameter is missing.")?;
        change(c, Change { notes: Some(notes.into()), ..Change::default() })
    }),
    ("set_password", |c| {
        let password = Some(Secret(c.params.required("password")?.into()));
        change(c, Change { password, ..Change::default() })
    }),
    ("set_roles", |c| {
        // Documented: without a role, the user has none after this.
        let roles = Some(roles(c, "role")?.unwrap_or_default());
        change(c, Change { roles, ..Change::default() })
    }),
    ("suspend_team_user", |c| suspend(c, Some(c.params.get("reason").unwrap_or_default().into()))),
];

/// Published as one role. Undocumented, but there are four, so this is a list.
pub const TEAM_ROLES: &[(&str, Handler)] = &[("list_feature_descriptions", |c| {
    let Reply::Roles(all) = ask(c, Op::Roles)? else { return Err(unexpected()) };
    let row = |(role, features): (Role, Vec<String>)| {
        let title = match role {
            Role::Admin => "Administrator",
            Role::Database => "Databases",
            Role::Email => "Email",
            Role::Web => "Websites",
        };
        json!({ "id": role.name(), "title": title, "features": features })
    };
    Ok(all.into_iter().map(row).collect())
})];

pub const USER_MANAGER: &[(&str, Handler)] = &[
    ("change_password", account::change_password),
    ("check_account_conflicts", |c| {
        let login = c.params.required("full_username")?.to_ascii_lowercase();
        let found = users(c)?.into_iter().find(|u| u.login == login);
        let accounts = found.as_ref().map_or_else(|| json!({}), nested);
        Ok(json!({ "accounts": accounts, "conflict": found.is_some() as u8 }))
    }),
    ("create_user", create_user),
    ("delete_user", |c| {
        let login = login(c)?;
        ask(c, Op::RemoveUser { account: c.user.into(), login: login.clone() })?;
        // Documented: what is left under this name, if anything is.
        Ok(users(c)?.iter().find(|u| u.login == login).map_or(Value::Null, nested))
    }),
    ("dismiss_merge", |c| {
        let services = chosen(c, "dismiss")?;
        ask(c, Op::Dismiss { account: c.user.into(), login: login(c)?, services }).map(|_| Value::Null)
    }),
    ("edit_user", |c| {
        reserved(c)?;
        let login = login(c)?;
        let op = Op::ChangeUser {
            account: c.user.into(),
            login: login.clone(),
            password: c.params.text("password").map(|p| Secret(p.into())),
            real_name: c.params.get("real_name").map(Into::into),
            alternate_email: c.params.get("alternate_email").map(Into::into),
            services: Box::new(services(c)?),
        };
        ask(c, op)?;
        found(c, &login)
    }),
    ("list_users", |c| {
        let flat = c.params.flag("flat")? == Some(true);
        let mut rows = vec![owner(c)];
        for user in users(c)? {
            // Documented: `flat` leaves nothing inside another row.
            if flat { rows.extend(all_rows(&user)) } else { rows.push(nested(&user)) }
        }
        Ok(rows.into())
    }),
    ("lookup_service_account", |c| {
        let login = c.params.required("full_username")?.to_ascii_lowercase();
        let kind = c.params.required("type")?;
        let service = Service::from_name(kind).ok_or("“type” must be email, ftp or webdisk.")?;
        let found = users(c)?.into_iter().find(|u| u.login == login);
        let row = found.and_then(|u| {
            let all = [(&u.linked, false), (&u.free, false), (&u.dismissed, true)];
            let mut all = all.into_iter().filter_map(|(l, dismissed)| Some((only(l, service)?, dismissed)));
            all.next().map(|(logins, dismissed)| service_row(&u, &logins, dismissed))
        });
        row.ok_or_else(|| format!("There is no login “{}” for this service.", login.escape_debug()).into())
    }),
    ("lookup_user", |c| {
        let guid = c.params.required("guid")?;
        let user = users(c)?.into_iter().find(|u| u.own.as_ref().is_some_and(|o| o.guid == guid));
        user.as_ref().map(nested).ok_or_else(|| "There is no user with this “guid”.".into())
    }),
    ("merge_service_account", |c| {
        let (login, services) = (login(c)?, chosen(c, "merge")?);
        ask(c, Op::Link { account: c.user.into(), login: login.clone(), services })?;
        found(c, &login)
    }),
    ("unlink_service_account", |c| {
        let service = c.params.required("service")?;
        let service = Service::from_name(service).ok_or("“service” must be email, ftp or webdisk.")?;
        let (login, dismiss) = (login(c)?, c.params.flag("dismiss")? == Some(true));
        ask(c, Op::Unlink { account: c.user.into(), login: login.clone(), service, dismiss })?;
        found(c, &login)
    }),
];

/// Ours: what the screens of the owner and of a team user show, and the documentation has no function for.
pub const OWN: &[(&str, Handler)] = &[
    ("change_me", |c| {
        let text = |name: &str| c.params.get(name).map(str::to_owned);
        let op = Op::ChangeMe { locale: text("locale"), contact: text("email1"), second_contact: text("email2") };
        ask(c, op).map(|_| Value::Null)
    }),
    ("get_history", |c| {
        let Reply::History { on, events } = ask(c, Op::History { account: c.user.into() })? else {
            return Err(unexpected());
        };
        let row = |e: panelkeel_proto::people::Event| {
            json!({
                "time": e.at, "user": e.login, "api_version": e.version, "call": e.call,
                "origin": if e.by_token { "token" } else { "screen" },
            })
        };
        Ok(json!({ "enabled": on as u8, "calls": events.into_iter().map(row).collect::<Vec<_>>() }))
    }),
    ("get_me", |c| match ask(c, Op::Me)? {
        Reply::Me(me) => Ok(me.map_or(Value::Null, |m| json!({ "username": m.name.clone(), "info": info(&m) }))),
        _ => Err(unexpected()),
    }),
];

fn ask(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::People(op))? {
        AnyReply::People(Reply::NotSent(why)) => {
            c.warn(format!("The user was made, but the message with the link was not sent: {why}"));
            Ok(Reply::Done)
        }
        AnyReply::People(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn change(c: &Ctx, change: Change) -> Handled {
    let name = c.params.required("user")?.into();
    ask(c, Op::ChangeMember { account: c.user.into(), name, change: Box::new(change) }).map(|_| Value::Null)
}

fn suspend(c: &Ctx, reason: Option<String>) -> Handled {
    let name = c.params.required("user")?.into();
    ask(c, Op::SuspendMember { account: c.user.into(), name, reason }).map(|_| Value::Null)
}

pub(crate) fn team(c: &Ctx) -> Result<(u64, u64, Vec<Member>), Stop> {
    match ask(c, Op::Team { account: c.user.into() })? {
        Reply::Team { most, used, members } => Ok((most, used, members)),
        _ => Err(unexpected()),
    }
}

/// Nothing if the parameter is not there. An empty one is no role.
fn roles(c: &Ctx, parameter: &str) -> Result<Option<BTreeSet<Role>>, Stop> {
    let Some(text) = c.params.get(parameter) else { return Ok(None) };
    let role = |name: &str| {
        Role::from_name(name)
            .ok_or_else(|| format!("“{}” is not a role. Use admin, database, email or web.", name.escape_debug()))
    };
    let names = text.split(',').map(str::trim).filter(|n| !n.is_empty());
    Ok(Some(names.map(role).collect::<Result<_, _>>()?))
}

/// Seconds since 1970, or a time from now such as `5 days`.
fn date(text: &str) -> Result<i64, Stop> {
    let text = text.trim();
    if let Ok(at) = text.parse() {
        return Ok(at);
    }
    let days = text.to_ascii_lowercase();
    let days =
        days.strip_suffix("days").or_else(|| days.strip_suffix("day")).and_then(|d| d.trim().parse::<i64>().ok());
    match days {
        Some(days @ 1..=36_500) => Ok(chrono::Utc::now().timestamp() + days * 86_400),
        _ => Err("The date must be a number of seconds since 1970, or a time from now, such as “5 days”.".into()),
    }
}

/// The parameters that begin with `services.`.
fn services(c: &Ctx) -> Result<Services, Stop> {
    let p = c.params;
    let text = |name: &str| p.text(name).map(str::to_owned);
    let quota = match p.text("services.email.quota") {
        None => None,
        Some("0" | "unlimited") => Some(Quota::Unlimited),
        Some(n) => Some(Quota::Mb(
            n.parse().map_err(|_| "“services.email.quota” must be a whole number of MB, or “unlimited”.")?,
        )),
    };
    Ok(Services {
        email: p.flag("services.email.enabled")?,
        email_quota: quota,
        ftp: p.flag("services.ftp.enabled")?,
        ftp_dir: text("services.ftp.homedir"),
        webdisk: p.flag("services.webdisk.enabled")?,
        webdisk_dir: text("services.webdisk.homedir"),
        webdisk_read_only: match p.text("services.webdisk.perms") {
            None => None,
            Some(perms) => Some(crate::webdisk::read_only(perms)?),
        },
        webdisk_private: p.flag("services.webdisk.private")?,
        webdisk_digest: p.flag("services.webdisk.enabledigest")?,
    })
}

fn add_member(c: &Ctx) -> Handled {
    let p = c.params;
    // Documented: this function wants “roles”. With the other name, a user would have no role without a word.
    if p.get("role").is_some() {
        return Err("Use “roles”, not “role”.".into());
    }
    let invite = p.flag("activation_email")? == Some(true);
    let password = p.text("password").map(|w| Secret(w.into()));
    if invite && password.is_some() {
        c.warn("“password” had no effect, because “activation_email” lets the user set one.");
    }
    let expires = p.text("expire_date").map(date).transpose()?;
    let change = Change {
        contact: Some(p.required("email1")?.into()),
        second_contact: p.text("email2").map(Into::into),
        roles: roles(c, "roles")?,
        notes: p.text("notes").map(Into::into),
        expires: expires.map(Expiry::At),
        expire_reason: p.text("expire_reason").map(Into::into),
        password,
        services: services(c)?,
        ..Change::default()
    };
    let name = p.required("user")?.into();
    ask(c, Op::AddMember { account: c.user.into(), name, invite, change: Box::new(change) })?;
    // Undocumented what it is for a user who does not expire.
    Ok(json!(expires.unwrap_or(0)))
}

/// Undocumented how a date looks that is not set: here it is 0.
fn info(m: &Member) -> Value {
    let on = |on: bool| if on { "1" } else { "0" };
    json!({
        "contact-email": m.contact, "secondary-contact-email": m.second_contact,
        "created": m.created_at, "lastlogin": m.last_sign_in.unwrap_or(0),
        "expire_date": m.expires_at.unwrap_or(0), "expire_reason": m.expire_reason,
        "suspend_date": m.suspended_at.unwrap_or(0), "suspend_reason": m.suspend_reason,
        "locale": m.locale, "notes": m.notes,
        // Nobody needs the hash, so nobody gets it.
        "password": if m.has_password { "********" } else { "" },
        "roles": m.roles.iter().map(|r| r.name()).collect::<Vec<_>>(),
        // Undocumented: what each of these holds. Here, whether the user has it.
        "services": {
            "email": on(m.services.email.is_some()), "ftp": m.services.ftp.is_some() as u8,
            "webdisk": on(m.services.webdisk.is_some()),
        },
    })
}

fn list_team(c: &Ctx) -> Handled {
    let (_, _, members) = team(c)?;
    match c.params.text("format").unwrap_or("array") {
        "array" => {
            let row = |m: &Member| {
                let mut row = info(m);
                row["username"] = json!(m.name);
                row
            };
            Ok(members.iter().map(row).collect())
        }
        // Undocumented: the published shape has one user. Here each has its name as the key.
        "hash" => {
            let users: Map<_, _> = members.iter().map(|m| (m.name.clone(), info(m))).collect();
            Ok(json!({ "owner": c.user, "users": users }))
        }
        _ => Err("“format” must be “array” or “hash”.".into()),
    }
}

fn users(c: &Ctx) -> Result<Vec<User>, Stop> {
    match ask(c, Op::Users { account: c.user.into() })? {
        Reply::Users(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn found(c: &Ctx, login: &str) -> Handled {
    users(c)?.iter().find(|u| u.login == login).map(nested).ok_or_else(unexpected)
}

fn login(c: &Ctx) -> Result<String, Stop> {
    let (name, domain) = (c.params.required("username")?, c.params.required("domain")?);
    Ok(format!("{name}@{domain}").to_ascii_lowercase())
}

/// Services with `services.<name>.<what>=1`.
fn chosen(c: &Ctx, what: &str) -> Result<BTreeSet<Service>, Stop> {
    let mut all = BTreeSet::new();
    for service in Service::ALL {
        if c.params.flag(&format!("services.{}.{what}", service.name()))? == Some(true) {
            all.insert(service);
        }
    }
    if all.is_empty() {
        Err(format!("Name at least one service with “services.….{what}”.").into())
    } else {
        Ok(all)
    }
}

/// Documented as kept for later use, and the only type is a subaccount.
fn reserved(c: &Ctx) -> Result<(), Stop> {
    for name in ["avatar_url", "phone_number"] {
        if c.params.text(name).is_some() {
            c.warn(format!("“{name}” had no effect. It is not stored."));
        }
    }
    match c.params.text("type") {
        None | Some("sub") => Ok(()),
        Some(_) => Err("“type” can only be “sub”.".into()),
    }
}

fn create_user(c: &Ctx) -> Handled {
    reserved(c)?;
    let p = c.params;
    let login = login(c)?;
    let op = Op::AddUser {
        account: c.user.into(),
        login: login.clone(),
        password: Secret(p.required("password")?.into()),
        real_name: p.get("real_name").unwrap_or_default().into(),
        alternate_email: p.get("alternate_email").unwrap_or_default().into(),
        invite: p.flag("send_invite")? == Some(true),
        welcome: p.flag("services.email.send_welcome_email")? == Some(true),
        services: Box::new(services(c)?),
    };
    ask(c, op)?;
    found(c, &login)
}

fn only(all: &Logins, service: Service) -> Option<Logins> {
    let none = Logins::default();
    match service {
        Service::Email => all.email.clone().map(|email| Logins { email: Some(email), ..none }),
        Service::Ftp => all.ftp.clone().map(|ftp| Logins { ftp: Some(ftp), ..none }),
        Service::Webdisk => all.webdisk.clone().map(|webdisk| Logins { webdisk: Some(webdisk), ..none }),
    }
}

fn each(all: &Logins) -> Vec<Logins> {
    Service::ALL.into_iter().filter_map(|s| only(all, s)).collect()
}

fn service_info(all: &Logins) -> Value {
    let path = |dir: &str| format!("/{dir}");
    let (mut email, mut ftp, mut disk) = (json!({ "enabled": 0 }), json!({ "enabled": 0 }), json!({ "enabled": 0 }));
    if let Some(e) = &all.email {
        email = json!({ "enabled": 1, "quota": e.quota_mb.unwrap_or(0) });
    }
    if let Some(f) = &all.ftp {
        ftp = json!({ "enabled": 1, "homedir": path(&f.dir), "quota": f.quota_mb });
    }
    if let Some(w) = &all.webdisk {
        let perms = if w.read_only { "ro" } else { "rw" };
        disk = json!({
            "enabled": 1, "homedir": path(&w.dir), "perms": perms, "private": w.private as u8,
            // Ours: the screens show it.
            "enabledigest": w.digest as u8,
        });
    }
    json!({ "email": email, "ftp": ftp, "webdisk": disk })
}

/// What every row has. `null` is what a kind of row does not have, as documented for several of them.
fn row(login: &str, kind: &str, logins: &Logins) -> Value {
    let (name, domain) = login.split_once('@').unwrap_or((login, ""));
    json!({
        "username": name, "domain": domain, "full_username": login, "type": kind, "guid": null,
        "alternate_email": null, "avatar_url": null, "phone_number": null, "real_name": null,
        "can_delete": 1, "can_set_password": 1, "can_set_quota": 1, "special": 0,
        "dismissed": 0, "dismissed_merge_candidates": [], "merge_candidates": [], "parent_type": null,
        "has_invite": 0, "has_expired_invite": 0, "invite_expiration": null, "has_siblings": 0,
        "issues": [], "services": service_info(logins), "sub_account_exists": 0, "synced_password": 0,
    })
}

/// The account's own user, which is always there.
fn owner(c: &Ctx) -> Value {
    let mut row = row(c.user, "cpanel", &Logins::default());
    for name in ["can_delete", "can_set_quota"] {
        row[name] = json!(0);
    }
    row["special"] = json!(1);
    row
}

fn service_row(user: &User, logins: &Logins, dismissed: bool) -> Value {
    let mut row = row(&user.login, "service", logins);
    let others = each(&user.linked).len() + each(&user.free).len() + each(&user.dismissed).len();
    row["dismissed"] = json!(dismissed as u8);
    row["has_siblings"] = json!((others > 1) as u8);
    row["sub_account_exists"] = json!(user.own.is_some() as u8);
    row["parent_type"] = json!(if user.own.is_some() { "sub" } else { "hypothetical" });
    row
}

fn own_row(user: &User, own: &Own) -> Value {
    let mut row = row(&user.login, "sub", &user.linked);
    row["guid"] = json!(own.guid);
    row["real_name"] = json!(own.real_name);
    row["alternate_email"] = json!(own.alternate_email);
    row["sub_account_exists"] = json!(1);
    row["synced_password"] = json!(own.same_password as u8);
    row["has_siblings"] = json!((!each(&user.free).is_empty()) as u8);
    if let Some(until) = own.invited_until {
        let late = until < chrono::Utc::now().timestamp();
        row["has_invite"] = json!(!late as u8);
        row["has_expired_invite"] = json!(late as u8);
        row["invite_expiration"] = json!(until);
    }
    if own.team {
        // The team has its own functions, with its own rules.
        row["can_delete"] = json!(0);
    }
    row
}

/// One row for a name, with the others in it.
fn nested(user: &User) -> Value {
    let list = |logins: &Logins, dismissed| -> Vec<Value> {
        each(logins).iter().map(|l| service_row(user, l, dismissed)).collect()
    };
    let (free, dismissed) = (list(&user.free, false), list(&user.dismissed, true));
    let mut row = match &user.own {
        Some(own) => own_row(user, own),
        // One login alone is just that. Several could become a user.
        None if free.len() + dismissed.len() == 1 => {
            return free.into_iter().chain(dismissed).next().unwrap_or(Value::Null);
        }
        None => row(&user.login, "hypothetical", &Logins::default()),
    };
    row["merge_candidates"] = free.into();
    row["dismissed_merge_candidates"] = dismissed.into();
    row
}

fn all_rows(user: &User) -> Vec<Value> {
    let own = user.own.iter().map(|own| own_row(user, own));
    let free = each(&user.free).into_iter().map(|l| service_row(user, &l, false)).collect::<Vec<_>>();
    let dismissed = each(&user.dismissed).into_iter().map(|l| service_row(user, &l, true)).collect::<Vec<_>>();
    own.chain(free).chain(dismissed).collect()
}
