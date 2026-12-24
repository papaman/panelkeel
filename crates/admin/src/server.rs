//! Server functions (API 1) for the server itself: services, health, name,
//! addresses and messages to the administrator. Those in [`OWN`] are ours:
//! nothing is documented for what they do.

use crate::{Ctx, Handled, Handler, Stop, data, settings, unexpected};
use panelkeel_proto::Reply as AnyReply;
use panelkeel_proto::server::{Address, Event, Importance, Op, Reply, Service};
use panelkeel_proto::settings::{self as store, Kind, Module};
use serde_json::{Value, json};
use std::net::{IpAddr, Ipv4Addr};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("addips", add_ips),
    ("configureservice", configure_service),
    ("delip", delete_ip),
    ("enable_monitor_all_enabled_services", monitor_all),
    ("get_all_contact_importances", importances),
    ("get_application_contact_event_importance", event_importance),
    ("get_application_contact_importance", app_importance),
    ("get_disk_usage", disk_usage_of_accounts),
    ("get_public_ip", public_ip),
    ("get_shared_ip", shared_ip),
    ("getdiskusage", disk_usage),
    ("listips", list_ips),
    ("listipv6s", list_ipv6s),
    ("nat_set_public_ip", set_public_ip),
    ("reboot", reboot),
    ("restartservice", restart_service),
    ("servicestatus", service_status),
    ("set_application_contact_event_importance", set_event_importance),
    ("set_application_contact_importance", set_app_importance),
    ("sethostname", set_hostname),
    ("setresolvers", set_resolvers),
    ("setsiteip", set_site_ip),
    ("system_needs_reboot", needs_reboot),
    ("update_contact_email", update_contact_email),
];

/// Not documented anywhere else than in docs/parts/server.md.
pub const OWN: &[(&str, Handler)] = &[
    ("panelkeel_addresses", addresses_in_full),
    ("panelkeel_health", health),
    ("panelkeel_log", log),
    ("panelkeel_send_test_message", test_message),
    ("panelkeel_server_identity", identity),
    ("panelkeel_services", services_in_full),
    ("panelkeel_set_debug_log", set_debug_log),
    ("panelkeel_set_time_zone", set_time_zone),
    ("panelkeel_settings", all_settings),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Server(op))? {
        AnyReply::Server(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

/// Some of these functions are documented with their answer in unusual places.
pub(crate) fn finish(function: &str, answer: &mut Value) {
    let Some(all) = answer.as_object_mut() else { return };
    match function {
        "addips" | "sethostname" | "setresolvers" => {
            if let Some(output) = all.remove("data") {
                all["metadata"]["output"] = output;
            }
        }
        // Documented as a text, unlike the output of other functions.
        "validate_exim_configuration_syntax" => {
            if let Some(text) = all["metadata"].pointer_mut("/output/raw").map(Value::take) {
                all["metadata"]["output"] = text;
            }
        }
        "system_needs_reboot" => {
            if let Some(Value::Object(inner)) = all.remove("data") {
                all.extend(inner);
            }
        }
        _ => {}
    }
}

fn ipv4(c: &Ctx, name: &str) -> Result<Ipv4Addr, String> {
    c.params.required(name)?.trim().parse().map_err(|_| format!("“{name}” must be an IPv4 address."))
}

/// Refuses parameters that would otherwise be ignored without a word.
fn refuse(c: &Ctx, name: &str, why: &str) -> Result<(), String> {
    if c.params.text(name).is_some() { Err(format!("“{name}” is not supported: {why}")) } else { Ok(()) }
}

fn services(c: &Ctx, name: Option<&str>) -> Result<Vec<Service>, Stop> {
    match call(c, Op::Services { name: name.map(Into::into) })? {
        Reply::Services(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn service_status(c: &Ctx) -> Handled {
    let row = |s: Service| {
        let mut row = json!({
            "name": s.name, "display_name": s.title, "installed": s.installed as u8, "enabled": s.enabled as u8,
            "monitored": s.monitored as u8,
        });
        // Documented: missing for a service that is not monitored.
        if s.monitored {
            row["running"] = json!(s.running as u8);
        }
        row
    };
    let all: Vec<Value> = services(c, c.params.text("service"))?.into_iter().map(row).collect();
    data(json!({ "service": all }))
}

fn services_in_full(c: &Ctx) -> Handled {
    let row = |s: Service| {
        json!({
            "name": s.name, "display_name": s.title, "installed": s.installed as u8, "enabled": s.enabled as u8,
            "monitored": s.monitored as u8, "running": s.running as u8, "problem": s.problem,
            "shares_with": s.shares_with, "fixed": s.fixed as u8,
        })
    };
    data(json!({ "service": services(c, None)?.into_iter().map(row).collect::<Vec<_>>() }))
}

fn restart_service(c: &Ctx) -> Handled {
    let name = c.params.required("service")?.to_owned();
    let later = c.params.flag("queue_task")?.unwrap_or(false);
    let Reply::Restarted { name, output } = call(c, Op::Restart { name, later })? else { return Err(unexpected()) };
    data(json!({ "service": name, "output": output }))
}

fn configure_service(c: &Ctx) -> Handled {
    refuse(c, "exim-altportnum", "the mail server already listens on port 587 for mail programs.")?;
    let name = c.params.required("service")?.to_owned();
    let (enabled, monitored) = (c.params.flag("enabled")?, c.params.flag("monitored")?);
    if enabled.is_none() && monitored.is_none() {
        return Err("Give “enabled” or “monitored”. Without them there is nothing to change.".into());
    }
    call(c, Op::Configure { name, enabled, monitored })?;
    Ok(("OK".into(), None, None))
}

fn monitor_all(c: &Ctx) -> Handled {
    let Reply::Services(all) = call(c, Op::MonitorAll)? else { return Err(unexpected()) };
    let row = |s: Service| json!({ "service": s.name, "monitored": s.monitored as u8 });
    let all: Vec<Value> = all.into_iter().filter(|s| s.installed).map(row).collect();
    data(json!({ "services": all }))
}

fn disk_usage(c: &Ctx) -> Handled {
    let Reply::Disks(all) = call(c, Op::Disks)? else { return Err(unexpected()) };
    let rows: Vec<Value> = all
        .into_iter()
        .map(|d| {
            json!({
                "available": d.available, "used": d.used, "total": d.total, "percentage": d.percent(),
                "device": d.device, "disk": d.device.rsplit('/').next().unwrap_or_default(),
                "filesystem": d.mount, "mount": d.mount,
                "inodes_available": d.inodes.saturating_sub(d.inodes_used), "inodes_used": d.inodes_used,
                "inodes_total": d.inodes, "inodes_ipercentage": d.inode_percent(),
            })
        })
        .collect();
    data(json!({ "partition": rows }))
}

fn disk_usage_of_accounts(c: &Ctx) -> Handled {
    match c.params.text("cache_mode") {
        None | Some("on") => {}
        Some("off") => return Err("Reading without the cache is not supported. It is at most five minutes old.".into()),
        Some(_) => return Err("“cache_mode” must be “on” or “off”.".into()),
    }
    let AnyReply::Accounts(all) = c.call(panelkeel_proto::Op::ListAccounts { search: None })? else {
        return Err(unexpected());
    };
    let row = |a: panelkeel_proto::AccountInfo| {
        json!({
            "user": a.user, "blocks_used": a.disk_used_mb * 1024, "blocks_limit": a.limits.quota_mb.map(|q| q * 1024),
            "inodes_used": a.inodes_used, "inodes_limit": null,
        })
    };
    data(json!({ "accounts": all.into_iter().map(row).collect::<Vec<_>>() }))
}

fn needs_reboot(c: &Ctx) -> Handled {
    let Reply::NeedsReboot(n) = call(c, Op::NeedsReboot)? else { return Err(unexpected()) };
    let needs = n.kernel.is_some() || !n.packages.is_empty() || n.other;
    let mut answer = json!({ "needs_reboot": needs as u8, "details": {} });
    if let Some((running, boot)) = n.kernel {
        answer["details"]["kernel"] = json!({ "running_version": running, "boot_version": boot });
    }
    if !n.packages.is_empty() {
        let all = n.packages.into_iter().map(|(name, version)| (name, json!(version)));
        answer["details"]["updates"] = panelkeel_api::object(all);
    }
    data(answer)
}

fn reboot(c: &Ctx) -> Handled {
    call(c, Op::Reboot { force: c.params.flag("force")?.unwrap_or(false) })?;
    Ok(("The server restarts now.".into(), None, None))
}

fn set_hostname(c: &Ctx) -> Handled {
    let name = c.params.required("hostname")?.to_owned();
    let warnings = match call(c, Op::SetHostname { name: name.clone() })? {
        Reply::Note(text) => text,
        _ => String::new(),
    };
    let done = format!("The host name is {name}.");
    let output = json!({ "messages": done, "warnings": warnings });
    Ok((format!("{done} {warnings}").trim_end().to_owned(), Some(output), None))
}

fn set_resolvers(c: &Ctx) -> Handled {
    // Documented: the second one is required too.
    let mut names = vec![c.params.required("nameserver1")?, c.params.required("nameserver2")?];
    names.extend(c.params.text("nameserver3"));
    let bad = |n: &str| format!("“{n}” is not an IP address.");
    let servers = names.iter().map(|n| n.trim().parse::<IpAddr>().map_err(|_| bad(n))).collect::<Result<_, _>>()?;
    call(c, Op::SetResolvers { servers })?;
    data(json!({ "messages": format!("The server finds names with {}.", names.join(", ")) }))
}

fn addresses(c: &Ctx) -> Result<Vec<Address>, Stop> {
    match call(c, Op::Addresses)? {
        Reply::Addresses(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn list_ips(c: &Ctx) -> Handled {
    let row = |a: Address| {
        let IpAddr::V4(ip) = a.address else { return None };
        let net = ipnet::Ipv4Net::new(ip, a.prefix).ok()?;
        Some(json!({
            "ip": ip, "public_ip": a.public, "netmask": net.netmask(), "network": net.network(),
            "if": a.interface, "active": a.up as u8, "mainaddr": a.main as u8,
            // Undocumented: an address counts as dedicated if one account alone has it.
            "dedicated": (!a.main && a.accounts.len() == 1) as u8,
            "used": (a.main || !a.accounts.is_empty()) as u8,
            "removable": (a.ours && !a.main && a.accounts.is_empty()) as u8,
        }))
    };
    data(json!({ "ip": addresses(c)?.into_iter().filter_map(row).collect::<Vec<_>>() }))
}

fn list_ipv6s(c: &Ctx) -> Handled {
    let all: Vec<_> = addresses(c)?.into_iter().filter(|a| a.address.is_ipv6()).collect();
    data(json!({ "ip": all.iter().map(|a| json!({ "ip": a.address })).collect::<Vec<_>>() }))
}

fn addresses_in_full(c: &Ctx) -> Handled {
    let row = |a: Address| {
        json!({
            "ip": a.address, "prefix": a.prefix, "interface": a.interface, "active": a.up as u8,
            "main": a.main as u8, "public_ip": a.public, "name": a.name, "accounts": a.accounts,
            "removable": (a.ours && !a.main && a.accounts.is_empty()) as u8,
        })
    };
    data(json!({ "ip": addresses(c)?.into_iter().map(row).collect::<Vec<_>>() }))
}

/// One address, or all that servers can have in a range of up to 254.
fn range(text: &str) -> Result<Vec<Ipv4Addr>, String> {
    let Some((_, prefix)) = text.split_once('/') else {
        return Ok(vec![text.parse().map_err(|_| "“ips” must be an IPv4 address or a range such as 192.0.2.0/28.")?]);
    };
    let net: ipnet::Ipv4Net = text.parse().map_err(|_| "“ips” is not a range of IPv4 addresses.")?;
    if !(24..=30).contains(&net.prefix_len()) {
        return Err(format!("A range must end with /24 to /30, not /{prefix}."));
    }
    // Undocumented: without the first and the last one, which name the network itself.
    Ok(net.hosts().collect())
}

fn add_ips(c: &Ctx) -> Handled {
    let mask = ipv4(c, "netmask")?;
    let prefix = ipnet::ipv4_mask_to_prefix(mask).map_err(|_| "“netmask” is not a network mask.")?;
    let mut addresses = range(c.params.required("ips")?.trim())?;
    for text in c.params.text("excludes").unwrap_or_default().split(',').map(str::trim).filter(|t| !t.is_empty()) {
        let out: Ipv4Addr = text.parse().map_err(|_| format!("“excludes”: {text} is not an IPv4 address."))?;
        addresses.retain(|a| *a != out);
    }
    let Reply::Messages(messages) = call(c, Op::AddAddresses { addresses, prefix })? else { return Err(unexpected()) };
    data(json!({ "messages": messages }))
}

fn delete_ip(c: &Ctx) -> Handled {
    let interface = c.params.text("ethernetdev").map(Into::into);
    let only_if_up = c.params.flag("skipifshutdown")?.unwrap_or(false);
    call(c, Op::RemoveAddress { address: ipv4(c, "ip")?, interface, only_if_up })?;
    Ok(("OK".into(), None, None))
}

fn shared_ip(c: &Ctx) -> Handled {
    let user = c.params.text("user").unwrap_or("root").to_owned();
    let Reply::SharedAddress(ip) = call(c, Op::SharedAddress { user })? else { return Err(unexpected()) };
    data(json!({ "ip": ip }))
}

fn public_ip(c: &Ctx) -> Handled {
    let ip: IpAddr = c.params.required("ip")?.trim().parse().map_err(|_| "“ip” must be an IP address.")?;
    let all = addresses(c)?;
    let found = all.iter().find(|a| a.address == ip || a.public == ip);
    let found = found.ok_or_else(|| format!("{ip} is not an address of this server."))?;
    data(json!({ "public_ip": found.public }))
}

fn set_public_ip(c: &Ctx) -> Handled {
    call(c, Op::SetPublicAddress { local: ipv4(c, "local_ip")?, public: ipv4(c, "public_ip")? })?;
    Ok(("OK".into(), None, None))
}

fn set_site_ip(c: &Ctx) -> Handled {
    let ip = ipv4(c, "ip")?;
    let account = match (c.params.text("user"), c.params.text("domain")) {
        (Some(_), Some(_)) => return Err("Give either “user” or “domain”, not both.".into()),
        (Some(user), None) => user.to_owned(),
        (None, Some(domain)) => {
            let by = panelkeel_proto::SearchBy::Domain;
            let search = panelkeel_proto::Search { by, text: domain.to_ascii_lowercase(), exact: true };
            let AnyReply::Accounts(found) = c.call(panelkeel_proto::Op::ListAccounts { search: Some(search) })? else {
                return Err(unexpected());
            };
            let only = "No account has this main domain. All domains of an account have the same address.";
            found.into_iter().next().ok_or(only)?.user
        }
        (None, None) => return Err("Give a “user” or a “domain”.".into()),
    };
    // People read private addresses in the list, and DNS needs the public one.
    let address = addresses(c)?
        .iter()
        .find(|a| a.address == IpAddr::V4(ip))
        .and_then(|a| if let IpAddr::V4(public) = a.public { Some(public) } else { None })
        .unwrap_or(ip);
    call(c, Op::MoveAccount { account, address })?;
    // Temporary domains do not exist here.
    data(json!({ "renamed_temporary_domains": [], "warnings": [] }))
}

fn update_contact_email(c: &Ctx) -> Handled {
    let value = c.params.required("contact_email")?.to_owned();
    settings::call(c, store::Op::Set { module: Module::Basic, key: "CONTACTEMAIL".into(), value })?;
    Ok(("OK".into(), None, None))
}

fn level(i: Importance) -> (u8, &'static str) {
    match i {
        Importance::Disabled => (0, "Disabled"),
        Importance::High => (1, "High"),
        Importance::Medium => (2, "Medium"),
        Importance::Low => (3, "Low"),
    }
}

fn events(c: &Ctx) -> Result<Vec<Event>, Stop> {
    match call(c, Op::Events)? {
        Reply::Events(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn importances(c: &Ctx) -> Handled {
    let row = |e: Event| {
        let (importance, name) = level(e.importance);
        json!({ "app": e.app, "event": e.event, "importance": importance, "name": name })
    };
    data(json!({ "importances": events(c)?.into_iter().map(row).collect::<Vec<_>>() }))
}

fn show_importance(c: &Ctx, event: Option<&str>) -> Handled {
    let app = c.params.required("app")?;
    let fits = |e: &Event| e.app == app && event.is_none_or(|n| n == e.event);
    // Undocumented: of several events, the most important one speaks for the app.
    let rank = |e: &Event| match level(e.importance).0 {
        0 => 4,
        n => n,
    };
    let found = events(c)?.into_iter().filter(fits).min_by_key(rank);
    let (importance, name) = level(found.ok_or("This server sends no messages with this name.")?.importance);
    data(json!({ "importance": importance, "name": name }))
}

fn app_importance(c: &Ctx) -> Handled {
    show_importance(c, None)
}

fn event_importance(c: &Ctx) -> Handled {
    show_importance(c, Some(c.params.required("event")?))
}

fn set_importance(c: &Ctx, event: Option<&str>) -> Handled {
    let importance = match c.params.required("importance")? {
        "High" => Importance::High,
        "Medium" => Importance::Medium,
        "Low" => Importance::Low,
        "Disabled" => Importance::Disabled,
        _ => return Err("“importance” must be “High”, “Medium”, “Low” or “Disabled”.".into()),
    };
    let app = c.params.required("app")?.to_owned();
    // Every event of the app, as the published example of the list writes it.
    let event = event.filter(|e| *e != "*").map(Into::into);
    call(c, Op::SetImportance { app, event, importance })?;
    Ok(("OK".into(), None, None))
}

fn set_app_importance(c: &Ctx) -> Handled {
    set_importance(c, None)
}

fn set_event_importance(c: &Ctx) -> Handled {
    set_importance(c, Some(c.params.required("event")?))
}

fn health(c: &Ctx) -> Handled {
    let Reply::Health(h) = call(c, Op::Health)? else { return Err(unexpected()) };
    data(json!({ "health": h }))
}

fn identity(c: &Ctx) -> Handled {
    let Reply::Identity(i) = call(c, Op::Identity)? else { return Err(unexpected()) };
    data(json!({ "identity": i }))
}

/// What was done, with what the caller should know about it.
fn noted(c: &Ctx, op: Op) -> Handled {
    let note = match call(c, op)? {
        Reply::Note(text) => text,
        _ => String::new(),
    };
    data(json!({ "note": note }))
}

fn set_time_zone(c: &Ctx) -> Handled {
    noted(c, Op::SetTimeZone { zone: c.params.required("zone")?.into() })
}

fn test_message(c: &Ctx) -> Handled {
    noted(c, Op::TestMessage)
}

fn set_debug_log(c: &Ctx) -> Handled {
    let on = c.params.flag("enabled")?.ok_or("The “enabled” parameter is required.")?;
    call(c, Op::SetDebugLog { on })?;
    Ok(("OK".into(), None, None))
}

fn log(c: &Ctx) -> Handled {
    let number = |name: &str, default: u64| match c.params.text(name) {
        None => Ok(default),
        Some(n) => n.parse().map_err(|_| format!("“{name}” must be a whole number.")),
    };
    let op = Op::Log {
        text: c.params.text("text").map(Into::into),
        problems: c.params.flag("problems")?.unwrap_or(false),
        seconds: number("seconds", 86_400)?,
        last: number("last", 200)? as usize,
    };
    let Reply::Log { entries, left_out, more, debug } = call(c, op)? else { return Err(unexpected()) };
    let rows: Vec<Value> = entries
        .into_iter()
        .map(|mut e| {
            // The same sentence as in the command, beside the fields that the screen shows on their own.
            let text = panelkeel_log::readable(&e);
            e.insert("readable".into(), json!(text));
            Value::Object(e)
        })
        .collect();
    data(json!({ "entries": rows, "left_out": left_out, "more": more, "debug": debug as u8 }))
}

/// A setting with what it may be, for a form.
pub(crate) fn setting(s: store::Setting) -> Value {
    let mut row = json!({
        "module": s.module.name(), "key": s.key, "part": s.part, "value": s.value, "default": s.default,
    });
    let kind = match s.kind {
        Kind::Flag => json!({ "type": "flag" }),
        Kind::Number { least, most } => json!({ "type": "number", "least": least, "most": most }),
        Kind::Decimal { least, most } => json!({ "type": "decimal", "least": least, "most": most }),
        Kind::Choice(all) => json!({ "type": "choice", "choices": all }),
        Kind::Text => json!({ "type": "text" }),
    };
    if let (Some(row), Value::Object(kind)) = (row.as_object_mut(), kind) {
        row.extend(kind);
    }
    row
}

fn all_settings(c: &Ctx) -> Handled {
    let store::Reply::Settings(all) = settings::call(c, store::Op::List)? else { return Err(unexpected()) };
    data(json!({ "settings": all.into_iter().map(setting).collect::<Vec<_>>() }))
}
