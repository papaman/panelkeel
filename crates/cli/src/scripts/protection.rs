//! Scripts for greylisting and for rules of the web application firewall.

use super::{Arguments, Done, Panel, Script, each, rows, text};
use serde_json::{Value, json};

pub const SCRIPTS: &[Script] = &[
    Script {
        name: "manage_greylisting",
        folder: "scripts",
        usage: "--trust=PROVIDER [--trust=PROVIDER ...] | --export | --import=FILE
Trusts mail providers, such as google, or prints or reads the list of trusted hosts as JSON.
--import adds the hosts of the list and removes none.
--init, --reset, --update_common_mail_providers and --export_to are refused:
the panel sets up the list and looks up the providers itself, and “--export > FILE” writes a file.",
        run: greylisting,
        values: &["trust", "import"],
        switches: &["export"],
    },
    Script {
        name: "modsec_vendor",
        folder: "scripts",
        usage: "list | add URL | remove ID | update (ID | URL | --auto) | enable ID | disable ID
enable-updates ID | disable-updates ID | enable-configs ID | disable-configs ID
Manages sets of rules for the web application firewall.",
        run: rule_sets,
        values: &[],
        switches: &["auto"],
    },
];

fn greylisting(p: &Panel, args: Arguments) -> Done {
    args.at_most(0)?;
    let providers = args.list("trust");
    match (providers.is_empty(), args.value("import"), args.has("export")) {
        (false, None, false) => each(&providers, |name| {
            let done = p.server("cpgreylist_trust_entries_for_common_mail_provider", &[("provider", name)])?;
            println!("{name}: {}", text(&done["metadata"]["reason"]));
            Ok(())
        }),
        (true, None, true) => {
            let known = p.server("read_cpgreylist_trusted_hosts", &[])?;
            let host = |h: &Value| json!({ "host_ip": h["host_ip"], "comment": h["comment"] });
            // Undocumented: the form of the file.
            let all: Vec<Value> = rows(&known["data"]["greylist_trusted_hosts"]).iter().map(host).collect();
            println!("{:#}", Value::from(all));
            Ok(())
        }
        (true, Some(file), false) => {
            let content = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            // The parser's own message could repeat a part of the file.
            let all: Vec<Value> =
                serde_json::from_slice(&content).map_err(|_| format!("{file} is not a list in JSON."))?;
            let hosts: Vec<(String, String)> = all.iter().map(|h| (text(&h["host_ip"]), text(&h["comment"]))).collect();
            if hosts.iter().any(|(host, _)| host.is_empty()) {
                return Err(format!("{file}: every entry needs a “host_ip”. Nothing was changed."));
            }
            let names: Vec<String> = hosts.iter().map(|(host, _)| host.clone()).collect();
            let mut comments = hosts.iter().map(|(_, comment)| comment.as_str());
            each(&names, |host| {
                let comment = comments.next().unwrap_or_default();
                p.server("create_cpgreylist_trusted_host", &[("ip", host), ("comment", comment)])?;
                println!("{host}");
                Ok(())
            })
        }
        _ => Err("Give exactly one of --trust, --import and --export, see --help.".into()),
    }
}

fn rule_sets(p: &Panel, args: Arguments) -> Done {
    args.at_most(2)?;
    let action = args.at(0).ok_or("Give an action, see --help.")?.replace('_', "-");
    if args.has("auto") && action != "update" {
        return Err("--auto belongs to “update”.".into());
    }
    let installed = || Ok::<_, String>(rows(&p.server("modsec_get_vendors", &[])?["data"]["vendors"]).to_vec());
    let target = || args.at(1).ok_or_else(|| format!("“{action}” needs one more argument, see --help."));
    let update = |url: &str| {
        let done = p.server("modsec_update_vendor", &[("url", url)])?;
        println!("{}", text(&done["metadata"]["reason"]));
        Ok(())
    };
    let function = match action.as_str() {
        "list" => {
            args.at_most(1)?;
            for v in installed()? {
                let on = |name: &str| if v[name] == 1 { "on" } else { "off" };
                let (id, name) = (text(&v["vendor_id"]), text(&v["name"]));
                println!("{id}: {name} ({}, automatic updates {})", on("enabled"), on("update"));
            }
            return Ok(());
        }
        "add" => {
            let done = p.server("modsec_add_vendor", &[("url", target()?)])?;
            println!("Added: {}", text(&done["data"]["vendor_id"]));
            return Ok(());
        }
        "update" if args.has("auto") => {
            args.at_most(1)?;
            let all = installed()?;
            let urls: Vec<String> =
                all.iter().filter(|v| v["update"] == 1).map(|v| text(&v["installed_from"])).collect();
            // The system's own set comes with packages, and has no address.
            let urls: Vec<String> = urls.into_iter().filter(|u| !u.is_empty()).collect();
            println!("Sets with automatic updates: {}.", urls.len());
            return each(&urls, update);
        }
        "update" => {
            let target = target()?;
            if target.contains("://") {
                return update(target);
            }
            let all = installed()?;
            let set = all.iter().find(|v| v["vendor_id"] == target);
            let url = text(&set.ok_or_else(|| format!("There is no set “{target}”."))?["installed_from"]);
            if url.is_empty() {
                return Err(format!("“{target}” comes with the operating system, which also updates it."));
            }
            return update(&url);
        }
        "remove" => "modsec_remove_vendor",
        "enable" => "modsec_enable_vendor",
        "disable" => "modsec_disable_vendor",
        "enable-updates" => "modsec_enable_vendor_updates",
        "disable-updates" => "modsec_disable_vendor_updates",
        "enable-configs" => "modsec_enable_vendor_configs",
        "disable-configs" => "modsec_disable_vendor_configs",
        _ => return Err(format!("There is no action “{action}”, see --help.")),
    };
    let done = p.server(function, &[("vendor_id", target()?)])?;
    println!("{}", text(&done["metadata"]["reason"]));
    Ok(())
}
