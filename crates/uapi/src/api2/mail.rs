//! API 2 `Email` and `SPFUI`. The names of its parameters are older than UAPI's.

use super::{Handler, Rows, all, done, uapi};
use crate::delivery as reports;
use crate::mail::overview;
use crate::{Ctx, Handled, Stop, domains, unexpected};
use panelkeel_proto::delivery;
use panelkeel_proto::dns::{self, StoredRecord};
use panelkeel_proto::mail::{DomainAction, Op, Reply, usual_spf};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use serde_json::{Map, Value, json};

pub const EMAIL: &[(&str, Handler)] = &[
    ("accountname", |c| named("account", email(c, "account_name", &[]))),
    ("adddomainforward", add_domain_forward),
    ("addforward", |c| all(email(c, "add_forwarder", &[]))),
    ("addmx", add_mx),
    ("addpop", |c| both(c, "add_pop")),
    ("browseboxes", |c| all(email(c, "browse_mailbox", &[]))),
    ("changemx", change_mx),
    ("checkmaindiscard", check_main_discard),
    ("deletefilter", delete_filter),
    ("delforward", delete_forward),
    ("delmx", |c| all(email(c, "delete_mx", &new_mx(c)?))),
    ("delpop", delete_pop),
    ("disablefilter", |c| all(email(c, "disable_filter", &owner(c)))),
    ("editquota", edit_quota),
    ("enablefilter", |c| all(email(c, "enable_filter", &owner(c)))),
    // Documented: the next two only fill a menu of old screens.
    ("filteractions", |_| Ok(vec![])),
    ("filterrules", |_| Ok(vec![])),
    ("fetchautoresponder", fetch_auto_responder),
    ("fetchcharmaps", |c| all(email(c, "fetch_charmaps", &[]))),
    ("filterlist", |c| {
        let mut rows = all(email(c, "list_filters", &[]))?;
        rows.iter_mut().for_each(|r| r["unescaped"] = json!(1));
        Ok(rows)
    }),
    ("filtername", filter_name),
    ("get_archiving_configuration", |c| all(email(c, "get_archiving_configuration", &[]))),
    ("get_archiving_default_configuration", |c| {
        // Undocumented in which form: the settings of one domain, instead of those for new ones.
        let Some(domain) = c.params.text("domain") else {
            return all(email(c, "get_archiving_default_configuration", &[]));
        };
        let of_domain = all(email(c, "get_archiving_configuration", &[("domain", domain)]))?;
        let one = of_domain.first().ok_or("The account has no such domain.")?;
        let row = |name: &str| {
            let on = one.get(format!("archive_{name}"))?;
            let days = &one[format!("archive_{name}_retain_days")];
            Some(json!({ "direction": name, "enabled": on, "retention_period": days }))
        };
        Ok(["incoming", "outgoing", "mailman"].into_iter().filter_map(row).collect())
    }),
    ("get_archiving_types", |c| all(email(c, "get_archiving_types", &[]))),
    ("get_default_email_quota", |c| named("get_default_email_quota", email(c, "get_default_email_quota_mib", &[]))),
    ("get_email_signing", get_signing),
    ("get_max_email_quota", |c| named("get_max_email_quota", email(c, "get_max_email_quota_mib", &[]))),
    ("getabsbrowsedir", |c| {
        let dir = crate::mail::folder(c)?;
        Ok(vec![json!({ "absdir": format!("{}/{dir}", crate::fileman::home(c)?) })])
    }),
    ("getalwaysaccept", routing),
    ("getdiskusage", |c| all(email(c, "get_disk_usage", &[]))),
    ("getmxcheck", routing),
    ("has_delegated_mailman_lists", |c| {
        let has = crate::lists::has_delegated_mailman_lists(c)?;
        Ok(vec![json!({ "has_delegated_mailman_lists": has.to_string() })])
    }),
    ("list_system_filter_info", |c| all(email(c, "list_system_filter_info", &[]))),
    ("listaliasbackups", |c| all(email(c, "list_forwarders_backups", &[]))),
    ("listautoresponders", |c| each_domain(c, "list_auto_responders")),
    ("listdefaultaddresses", |c| all(email(c, "list_default_address", &[]))),
    ("listdomainforwards", |c| all(email(c, "list_domain_forwarders", &[]))),
    ("listfilterbackups", |c| all(email(c, "list_filters_backups", &[]))),
    ("listfilters", list_filters),
    ("listforwards", |c| each_domain(c, "list_forwarders")),
    ("listlists", |c| all(email(c, "list_lists", &[]))),
    ("listmaildomains", list_mail_domains),
    ("listmx", |c| all(email(c, "list_mxs", &[]))),
    ("listmxs", |c| all(email(c, "list_mxs", &[]))),
    ("listpops", |c| all(email(c, "list_pops", &[]))),
    ("listpopssingle", |c| all(email(c, "list_pops", &[]))),
    // Its published answer has no picture.
    ("listpopswithimage", |c| all(email(c, "list_pops", &[]))),
    ("listpopswithdisk", list_pops_with_disk),
    ("loadfilter", load_filter),
    ("passwdpop", |c| both(c, "passwd_pop")),
    ("reorderfilters", |c| email(c, "reorder_filters", &[]).map(|_| vec![json!({ "ok": 1 })])),
    ("set_archiving_configuration", |c| {
        c.params.required("domains")?;
        // Documented here: a kind that is not named is kept for ever.
        let kinds = ["incoming", "outgoing", "mailman"].map(|n| (n, c.params.get(n).unwrap_or("0")));
        all(email(c, "set_archiving_configuration", &kinds))
    }),
    ("set_archiving_default_configuration", |c| all(email(c, "set_archiving_default_configuration", &[]))),
    ("set_email_signing", set_signing),
    ("setalwaysaccept", |c| all(email(c, "set_always_accept", &[]))),
    ("setdefaultaddress", |c| all(email(c, "set_default_address", &[]))),
    ("setmxcheck", |c| all(email(c, "set_always_accept", &[]))),
    ("storefilter", store_filter),
];

pub const SPF: &[(&str, Handler)] = &[
    ("available", |c| spf(c, |_| Ok(json!({ "available": 1 })))),
    ("get_raw_record", |c| spf(c, raw_record)),
    ("getmainserverip", |c| spf(c, |c| Ok(json!({ "mainserverip": domains::account(c)?.ip })))),
    ("install", |c| spf(c, install_spf)),
    ("installed", |c| {
        spf(c, |c| {
            // The record is published as soon as it is there.
            let there = overview(c)?.domains.first().is_some_and(|d| d.spf) as u8;
            Ok(json!({ "installed": there, "active": there }))
        })
    }),
    ("uninstall", |c| spf(c, uninstall_spf)),
];

pub const EMAIL_TRACK: &[(&str, Handler)] = &[
    ("search", |c| {
        let mut filter = delivery::Filter { kinds: vec![delivery::Kind::Failure], ..Default::default() };
        for kind in [delivery::Kind::Success, delivery::Kind::Defer] {
            if c.params.flag(kind.name())? == Some(true) {
                filter.kinds.push(kind);
            }
        }
        let op = delivery::Op::Search { account: Some(c.user.into()), filter };
        let delivery::Reply::Found { rows, cut } = reports::call(c, op)? else { return Err(unexpected()) };
        if cut {
            c.warn(reports::CUT);
        }
        Ok(rows.iter().map(reports::row).collect())
    }),
    ("stats", |c| {
        let op = delivery::Op::Senders { account: Some(c.user.into()), filter: Default::default() };
        let delivery::Reply::Senders(all) = reports::call(c, op)? else { return Err(unexpected()) };
        let sum = |of: fn(&delivery::Counts) -> u64| all.iter().map(|s| of(&s.counts)).sum::<u64>().to_string();
        Ok(vec![json!({
            "DEFERCOUNT": sum(|n| n.defer), "DEFERFAILCOUNT": sum(|n| n.defer + n.failure),
            "FAILCOUNT": sum(|n| n.failure), "INPROGRESSCOUNT": sum(|n| n.in_progress),
            "SENDCOUNT": sum(|n| n.sent), "SUCCESSCOUNT": sum(|n| n.success), "TOTALSIZE": sum(|n| n.bytes),
        })])
    }),
    ("trace", |c| {
        let address = c.params.required("address")?;
        let op = delivery::Op::Trace { account: Some(c.user.into()), address: address.into() };
        let delivery::Reply::Route(way) = reports::call(c, op)? else { return Err(unexpected()) };
        let mut route = Map::new();
        stations(&way, &mut route);
        Ok(vec![json!({ "route": route, "startaddress": address })])
    }),
];

/// Every address on the way, with where its mail goes next. The documentation shows only
/// other servers, so the texts of the rest are ours.
fn stations(way: &delivery::Step, route: &mut Map<String, Value>) {
    use delivery::Place;
    let mut rows = vec![];
    for to in &way.to {
        let (router, result) = match to {
            Place::Address(next) => {
                stations(next, route);
                ("forwarder", next.address.clone())
            }
            Place::Mailbox(name) => ("mailbox", name.clone()),
            Place::File(path) => ("file", path.clone()),
            Place::Command(command) => ("command", command.clone()),
            Place::Discarded => ("discard", "The message is thrown away.".into()),
            Place::Refused(why) => ("refuse", why.clone()),
            Place::Unknown(why) => ("unknown", why.clone()),
            Place::Private => ("mailbox", way.address.clone()),
            Place::Servers(all) => {
                rows.extend(all.iter().map(|(name, ip, priority)| {
                    let priority = priority.map_or(String::new(), |n| format!(" MX={n}"));
                    json!({ "result": format!("{name} [{ip}]{priority}"), "router": "lookuphost" })
                }));
                continue;
            }
        };
        rows.push(json!({ "result": result, "router": router }));
    }
    route.insert(way.address.clone(), json!(rows));
}

fn email(c: &Ctx, function: &str, more: &[(&str, &str)]) -> Handled {
    uapi(c, "Email", function, more)
}

fn named(name: &str, answer: Handled) -> Rows {
    Ok(vec![json!({ name: answer? })])
}

/// Documented for these functions: the name and the domain are two parameters, and both are required.
fn both(c: &Ctx, function: &str) -> Rows {
    c.params.required("domain")?;
    email(c, function, &[])?;
    done(c, |_| Ok(Value::Null))
}

fn delete_pop(c: &Ctx) -> Rows {
    let mut rows = both(c, "delete_pop")?;
    rows[0]["rawout"] = json!("");
    Ok(rows)
}

fn edit_quota(c: &Ctx) -> Rows {
    c.params.required("quota")?;
    both(c, "edit_pop_quota")
}

fn list_pops_with_disk(c: &Ctx) -> Rows {
    // Documented: from 95% on.
    let nearly_full = c.params.flag("nearquotaonly")? == Some(true);
    let mut rows = all(email(c, "list_pops_with_disk", &[("get_restrictions", "1")]))?;
    rows.retain(|r| !nearly_full || r["diskusedpercent_float"].as_f64().is_some_and(|p| p >= 95.0));
    for row in rows.iter_mut().filter_map(Value::as_object_mut) {
        for newer in ["diskusedpercent_float", "has_suspended", "hold_outgoing", "suspended_outgoing"] {
            row.remove(newer);
        }
    }
    Ok(rows)
}

/// UAPI wants a domain here. Without one, this answers for all of them.
fn each_domain(c: &Ctx, function: &str) -> Rows {
    if c.params.text("domain").is_some() {
        return all(email(c, function, &[]));
    }
    let mut rows = vec![];
    for domain in overview(c)?.domains {
        rows.extend(all(email(c, function, &[("domain", &domain.name)]))?);
    }
    Ok(rows)
}

fn list_mail_domains(c: &Ctx) -> Rows {
    let skip = (c.params.flag("skipmain")? == Some(true)) as usize;
    Ok(all(email(c, "list_mail_domains", &[]))?.into_iter().skip(skip).collect())
}

// ---- forwarders and answers ----

fn add_domain_forward(c: &Ctx) -> Rows {
    let (domain, to) = (c.params.required("domain")?, c.params.required("destdomain")?);
    let message = email(c, "add_domain_forwarder", &[])?;
    Ok(vec![json!({ "domain": domain, "destdomain": to, "statusmsg": message, "status": 1 })])
}

fn delete_forward(c: &Ctx) -> Rows {
    let which = [("address", c.params.required("email")?), ("forwarder", c.params.required("emaildest")?)];
    email(c, "delete_forwarder", &which)?;
    Ok(vec![json!({ "statusmsg": "OK", "status": 1 })])
}

fn check_main_discard(c: &Ctx) -> Rows {
    c.params.required("domain")?;
    let found = all(email(c, "list_default_address", &[("user", c.user)]))?;
    let discards = found.first().is_some_and(|d| d["defaultaddress"] == ":blackhole:");
    Ok(vec![json!({ "status": discards as u8 })])
}

fn fetch_auto_responder(c: &Ctx) -> Rows {
    let mut answer = email(c, "get_auto_responder", &[])?;
    for time in ["start", "stop"] {
        if answer[time] == 0 {
            answer[time] = Value::Null;
        }
    }
    Ok(vec![answer])
}

// ---- filters ----

/// UAPI wants the account's name for the filters of the whole account.
fn owner<'a>(c: &'a Ctx) -> [(&'static str, &'a str); 1] {
    [("account", c.params.text("account").unwrap_or(c.user))]
}

fn delete_filter(c: &Ctx) -> Rows {
    email(c, "delete_filter", &owner(c))?;
    Ok(vec![json!({ "filtername": c.params.text("filtername"), "deleted": 1 })])
}

fn filter_name(c: &Ctx) -> Rows {
    let there = all(email(c, "list_filters", &[]))?;
    // Counting alone could name a filter that exists.
    let free = (there.len() + 1..).map(|n| format!("Rule {n}")).find(|n| there.iter().all(|f| f["filtername"] != **n));
    Ok(vec![json!({ "filtername": free })])
}

fn load_filter(c: &Ctx) -> Rows {
    let mut filter = email(c, "get_filter", &owner(c))?;
    filter.as_object_mut().map(|f| f.remove("metadata"));
    Ok(vec![filter])
}

fn store_filter(c: &Ctx) -> Rows {
    email(c, "store_filter", &[])?;
    let [(_, account)] = owner(c);
    Ok(vec![json!({ "ok": 1, "account": account, "error": 0, "result": "The filter was saved." })])
}

/// The older form: one row for each action, with the conditions as text.
fn list_filters(c: &Ctx) -> Rows {
    let mut rows = vec![];
    for filter in all(email(c, "list_filters", &[("account", "")]))? {
        let list = |name: &str| filter[name].as_array().cloned().unwrap_or_default();
        let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
        let rule = |r: &Value| format!("{} {} “{}”", text(&r["part"]), text(&r["match"]), text(&r["val"]));
        let rules: Vec<String> = list("rules").iter().map(rule).collect();
        for action in list("actions") {
            let nice = match (action["action"].as_str(), action["dest"].as_str()) {
                (Some("save"), Some("/dev/null")) => "Discard",
                (Some("save"), _) => "Save to a folder",
                (Some("deliver"), _) => "Forward",
                (Some("pipe"), _) => "Send to a program",
                (Some("fail"), _) => "Send back",
                _ => "Stop",
            };
            rows.push(json!({ "dest": action["dest"], "nicedest": nice, "filter": rules.join(", ") }));
        }
    }
    Ok(rows)
}

// ---- mail exchangers ----

/// The first of the names that is given. The documentation lists several for the same value.
fn any_of<'a>(c: &'a Ctx, names: &[&str]) -> Option<&'a str> {
    names.iter().find_map(|n| c.params.text(n))
}

fn new_mx<'a>(c: &'a Ctx) -> Result<[(&'static str, &'a str); 2], Stop> {
    let name = any_of(c, &["exchange", "newmx", "exchanger"]).ok_or("The “exchange” parameter is required.")?;
    let priority = any_of(c, &["preference", "priority"]).ok_or("The “preference” parameter is required.")?;
    Ok([("exchanger", name), ("priority", priority)])
}

fn add_mx(c: &Ctx) -> Rows {
    // Documented as required, though nothing is replaced.
    for old in ["oldexchange", "oldmx", "oldexchanger", "oldpreference", "oldpriority"] {
        if c.params.text(old).is_some() {
            c.warn(format!("“{old}” had no effect."));
        }
    }
    all(email(c, "add_mx", &new_mx(c)?))
}

fn change_mx(c: &Ctx) -> Rows {
    let old = any_of(c, &["oldexchange", "oldmx", "oldexchanger"]).ok_or("The “oldexchange” parameter is required.")?;
    let mut more = new_mx(c)?.to_vec();
    more.push(("oldexchanger", old));
    more.push(("oldpriority", any_of(c, &["oldpreference", "oldpriority"]).unwrap_or_default()));
    all(email(c, "change_mx", &more))
}

fn routing(c: &Ctx) -> Rows {
    let row = |d: &Value| json!({ "domain": d["domain"], "mxcheck": d["mxcheck"], "alwaysaccept": d["alwaysaccept"] });
    Ok(all(email(c, "list_mxs", &[]))?.iter().map(row).collect())
}

// ---- signatures and senders ----

/// The documentation shows the two names and values in one list, and not as an object.
fn get_signing(c: &Ctx) -> Rows {
    let on = overview(c)?.domains.iter().any(|d| d.dkim) as u8;
    Ok(vec![json!("dkim_available"), json!(1), json!("dkim"), json!(on)])
}

fn set_signing(c: &Ctx) -> Rows {
    let (action, on, text) = match c.params.required("dkim")? {
        "1" | "y" | "yes" | "on" => (DomainAction::EnableDkim, 1, "DKIM signing enabled"),
        "0" | "n" | "no" | "off" => (DomainAction::DisableDkim, 0, "DKIM signing disabled"),
        _ => return Err("“dkim” must be 1 or 0.".into()),
    };
    on_domains(c, vec![], action)?;
    Ok(vec![json!(on), json!(text)])
}

/// No domains: all of the account. Fails if one of them did.
fn on_domains(c: &Ctx, domains: Vec<String>, action: DomainAction) -> Result<(), Stop> {
    let AnyReply::Mail(Reply::Domains(all)) =
        c.call(AnyOp::Mail(Op::Domains { account: Some(c.user.into()), domains, action }))?
    else {
        return Err(unexpected());
    };
    let failed: Vec<String> = all.iter().filter(|d| !d.done).map(|d| format!("{}: {}", d.domain, d.message)).collect();
    if failed.is_empty() { Ok(()) } else { Err(failed.join(" ").into()) }
}

fn spf(c: &Ctx, answer: fn(&Ctx) -> Handled) -> Rows {
    if c.params.text("user").is_some_and(|u| u != c.user) {
        return Err("“user” must be the account itself.".into());
    }
    all(answer(c))
}

fn raw_record(c: &Ctx) -> Handled {
    let zone = domains::account(c)?.websites.first().map(|w| w.domain.clone()).ok_or_else(unexpected)?;
    let op = dns::Op::Records { account: Some(c.user.into()), zone: zone.clone(), only_mx: false };
    let AnyReply::Dns(dns::Reply::Records { records, .. }) = c.call(AnyOp::Dns(op))? else { return Err(unexpected()) };
    let is_spf = |r: &&StoredRecord| {
        let here = r.record_type == "TXT" && r.name.trim_end_matches('.') == zone;
        here && r.data.concat().to_ascii_lowercase().starts_with("v=spf1")
    };
    let record = records.iter().find(is_spf).map(|r| r.data.concat());
    Ok(json!({ "record": record.unwrap_or_default() }))
}

/// Undocumented for domains that have a record: it stays, because the customer may have changed it.
fn install_spf(c: &Ctx) -> Handled {
    let missing: Vec<String> = overview(c)?.domains.into_iter().filter(|d| !d.spf).map(|d| d.name).collect();
    if !missing.is_empty() {
        let record = usual_spf(domains::account(c)?.ip);
        let records = vec![record; missing.len()];
        on_domains(c, missing, DomainAction::Spf(records))?;
    }
    Ok(json!({ "installed": "SPF has been enabled." }))
}

fn uninstall_spf(c: &Ctx) -> Handled {
    on_domains(c, vec![], DomainAction::RemoveSpf)?;
    Ok(json!({ "uninstalled": "SPF has been disabled." }))
}
