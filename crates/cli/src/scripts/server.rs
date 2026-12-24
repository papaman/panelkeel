//! Scripts for certificates and addresses.

use super::{Arguments, Done, Panel, Script, each, rows, text};
use serde_json::json;
use std::net::Ipv4Addr;

pub const SCRIPTS: &[Script] = &[
    Script {
        name: "autossl_check",
        folder: "bin",
        usage: "(--user=USER | --all)
Starts the check of automatic certificates for one account or for all accounts. It goes on in the background.",
        run: certificates,
        values: &["user"],
        switches: &["all"],
    },
    Script {
        name: "cleandns",
        folder: "scripts",
        usage: "\nRepairs zones that the name server does not have as the panel does, and removes those that belong to nobody.",
        run: clean_zones,
        values: &[],
        switches: &[],
    },
    Script {
        name: "swapip",
        folder: "bin",
        usage: "SOURCE_IP DESTINATION_IP FTP_IP DOMAIN[,DOMAIN ...]
Changes the A records with the source address in the DNS zones of these domains. Names that begin with “ftp.” get
the FTP address, all others the destination address. The websites themselves are not moved.",
        run: swap_address,
        values: &[],
        switches: &[],
    },
];

fn certificates(p: &Panel, args: Arguments) -> Done {
    args.at_most(0)?;
    match (args.value("user"), args.has("all")) {
        (Some(user), false) => p.server("start_autossl_check_for_one_user", &[("username", user)])?,
        (None, true) => p.server("start_autossl_check_for_all_users", &[])?,
        _ => return Err("Give either --user or --all.".into()),
    };
    println!("The check has started. The function get_autossl_problems_for_user shows what it could not do.");
    Ok(())
}

fn clean_zones(p: &Panel, args: Arguments) -> Done {
    args.at_most(0)?;
    let done = p.server("panelkeel_clean_dns", &[])?;
    for (what, zones) in [("Repaired", &done["data"]["repaired"]), ("Removed", &done["data"]["removed"])] {
        rows(zones).iter().for_each(|z| println!("{what}: {}", text(z)));
    }
    println!("{}", text(&done["metadata"]["reason"]));
    Ok(())
}

fn swap_address(p: &Panel, args: Arguments) -> Done {
    let address = |place, name| -> Result<Ipv4Addr, String> {
        let given = args.at(place).ok_or_else(|| format!("The {name} address is missing, see --help."))?;
        given.parse().map_err(|_| format!("“{given}” is not an IPv4 address."))
    };
    let (source, destination, ftp) = (address(0, "source")?, address(1, "destination")?, address(2, "FTP")?);
    // Undocumented: domains can also be arguments of their own, as the documented usage text shows.
    let domains: Vec<String> =
        args.plain.iter().skip(3).flat_map(|d| d.split(',')).filter(|d| !d.is_empty()).map(Into::into).collect();
    if domains.is_empty() {
        return Err("The domains are missing, see --help.".into());
    }
    let mut changed = 0;
    let done = each(&domains, |zone| {
        let known = p.server("dumpzone", &[("domain", zone)])?;
        let records = rows(&known["data"]["zone"]);
        let serial = records.iter().find(|r| r["type"] == "SOA").map(|r| text(&r["serial"]));
        let edits: Vec<String> = records
            .iter()
            .filter(|r| r["type"] == "A" && r["address"] == source.to_string())
            .filter_map(|r| {
                let new = if text(&r["name"]).starts_with("ftp.") { ftp } else { destination };
                let line = r["Line"].as_u64()?.checked_sub(1)?;
                let edit = json!({
                    "line_index": line, "dname": r["name"], "ttl": r["ttl"], "record_type": "A", "data": [new],
                });
                Some(edit.to_string())
            })
            .collect();
        if edits.is_empty() {
            return Err(format!("No A record has the address {source}."));
        }
        // All records of a zone in one change. The serial number makes sure that the lines are still the same.
        let names: Vec<String> = (0..edits.len()).map(|n| format!("edit-{n}")).collect();
        let serial = serial.ok_or("The zone has no serial number.")?;
        let mut params = vec![("zone", zone), ("serial", serial.as_str())];
        params.extend(names.iter().map(String::as_str).zip(edits.iter().map(String::as_str)));
        p.server("mass_edit_dns_zone", &params)?;
        changed += edits.len();
        Ok(())
    });
    println!("The system updated “{changed}” {}.", if changed == 1 { "entry" } else { "entries" });
    done
}
