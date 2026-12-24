//! Scripts for SPF, DKIM and the space of mailboxes.

use super::{Arguments, Done, Panel, Script, each, rows, text};

pub const SCRIPTS: &[Script] = &[
    Script {
        name: "enable_spf_dkim_globally",
        folder: "scripts",
        usage: "-x [--user=USER ...]
Publishes SPF and DKIM records for every domain of every account, or of the named ones.
A DKIM record that exists stays as it is. An SPF record that exists gets what is missing for this server.",
        run: enable_everywhere,
        values: &["user"],
        switches: &["x"],
    },
    Script {
        name: "spf_installer",
        folder: "bin",
        usage: "USER [POLICY [IS_COMPLETE [OVERWRITE [PRESERVE]]]]
Publishes an SPF record for every domain of the account. POLICY is a list with commas, such as
+ip4:192.0.2.0/24,+include:example.net. The other three are 1 or 0.
IS_COMPLETE: use the policy alone. OVERWRITE: also change domains that have a record. PRESERVE: add to that record.",
        run: install_spf,
        values: &[],
        switches: &[],
    },
    Script {
        name: "update_existing_mail_quotas_for_account",
        folder: "scripts",
        usage: "(--user USER | --all) --quota MEGABYTES
Changes the space of every mailbox of one account or of all accounts. 0 is the most that the account allows.",
        run: mailbox_quotas,
        values: &["user", "quota"],
        switches: &["all"],
    },
];

fn is_all(term: &str) -> bool {
    term.trim_start_matches(['+', '-', '~', '?']).eq_ignore_ascii_case("all")
}

/// The mechanism without its usual sign, to find the same one written in another way.
fn bare(term: &str) -> String {
    term.strip_prefix('+').unwrap_or(term).to_ascii_lowercase()
}

/// The parts of a policy, which can have commas or, as in the documented example, spaces between them.
fn terms(policy: &str) -> Vec<String> {
    let parts = policy.split(|c: char| c == ',' || c.is_whitespace());
    parts.filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("v=spf1")).map(Into::into).collect()
}

/// Undocumented: a complete policy is used alone. Another one ends with `~all`, as in new accounts.
fn record(policy: &str, complete: bool, ip: &str) -> String {
    let mut all = if complete { vec![] } else { terms(&format!("+a,+mx,+ip4:{ip}")) };
    for term in terms(policy) {
        if !all.iter().any(|t| bare(t) == bare(&term)) {
            all.push(term);
        }
    }
    // A redirect takes the place of the end.
    let ended = all.iter().any(|t| is_all(t) || t.to_ascii_lowercase().starts_with("redirect="));
    if !ended {
        all.push(if complete { "-all" } else { "~all" }.into());
    }
    format!("v=spf1 {}", all.join(" "))
}

/// Adds the parts of `new` that `old` lacks, before its end. The old end stays.
fn extended(old: &str, new: &str) -> String {
    let mut all = terms(old);
    for term in terms(new).into_iter().filter(|t| !is_all(t)) {
        if !all.iter().any(|t| bare(t) == bare(&term)) {
            // What follows “all” is never read, and modifiers have a “=”.
            let end = all.iter().position(|t| is_all(t) || t.contains('=')).unwrap_or(all.len());
            all.insert(end, term);
        }
    }
    format!("v=spf1 {}", all.join(" "))
}

/// What to publish for a domain with these SPF records, or nothing.
fn next(current: &[String], new: &str, overwrite: bool, preserve: bool) -> Result<Option<String>, String> {
    let wanted = match current {
        [] => new.to_owned(),
        _ if !overwrite => return Ok(None),
        [one] if preserve => extended(one, new),
        _ if preserve => return Err("There is more than one SPF record, so none can be kept.".into()),
        _ => new.to_owned(),
    };
    Ok((current != [wanted.clone()]).then_some(wanted))
}

/// Publishes the account's SPF records.
fn spf(p: &Panel, user: &str, policy: &str, complete: bool, overwrite: bool, preserve: bool) -> Done {
    each(&p.domains(user)?, |domain| {
        let known = p.server("validate_current_spfs", &[("domain", domain)])?;
        let known = rows(&known["data"]["payload"]).first().ok_or("The domain is unknown.")?;
        let current: Vec<String> = rows(&known["records"]).iter().map(|r| text(&r["current"])).collect();
        // With a record, an error is about that record, which may be replaced here. Without one there is no zone.
        if let (Some(problem), []) = (known["error"].as_str(), &current[..]) {
            return Err(problem.into());
        }
        let new = record(policy, complete, &text(&known["ip_address"]));
        match next(&current, &new, overwrite, preserve)? {
            Some(record) => publish(p, "install_spf_records", &[("domain", domain), ("record", &record)]),
            None => Ok(()),
        }
    })
}

/// These functions succeed as a whole and tell for each domain whether it worked.
fn publish(p: &Panel, function: &str, params: &[(&str, &str)]) -> Done {
    let done = p.server(function, params)?;
    match rows(&done["data"]["payload"]) {
        [row] if row["status"] == 1 => Ok(()),
        [row] => Err(text(&row["msg"])),
        _ => Err("The answer does not name the domain.".into()),
    }
}

fn enable_everywhere(p: &Panel, args: Arguments) -> Done {
    if !args.has("x") {
        return Err("This changes the DNS zones of all accounts. Run it with -x if you want that.".into());
    }
    args.at_most(0)?;
    let mut users = args.list("user");
    if users.is_empty() {
        users = p.accounts()?.iter().map(|a| text(&a["user"])).collect();
    }
    each(&users, |user| {
        let dkim = each(&p.domains(user)?, |domain| {
            let known = p.server("validate_current_dkims", &[("domain", domain)])?;
            let exists = rows(&known["data"]["payload"]).iter().any(|r| !rows(&r["records"]).is_empty());
            if exists { Ok(()) } else { publish(p, "enable_dkim", &[("domain", domain)]) }
        });
        spf(p, user, "", false, true, true)?;
        dkim?;
        println!("{user}: SPF and DKIM are published.");
        Ok(())
    })
}

fn install_spf(p: &Panel, args: Arguments) -> Done {
    let user = args.account()?;
    args.at_most(5)?;
    let flag = |place, name| match args.at(place) {
        None | Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(other) => Err(format!("{name} must be 1 or 0, not “{other}”.")),
    };
    let (complete, overwrite, preserve) = (flag(2, "IS_COMPLETE")?, flag(3, "OVERWRITE")?, flag(4, "PRESERVE")?);
    let policy = args.at(1).unwrap_or_default();
    if complete && terms(policy).is_empty() {
        return Err("A complete policy cannot be empty.".into());
    }
    // Documented: nothing is printed on success, and this text on failure.
    spf(p, user, policy, complete, overwrite, preserve)
        .map_err(|why| format!("{why}\nFailed to set up SPF for this user."))
}

fn mailbox_quotas(p: &Panel, args: Arguments) -> Done {
    // The documented examples have the number at the end, without “--quota”.
    args.at_most(1)?;
    let quota = match (args.value("quota"), args.at(0)) {
        (Some(q), None) | (None, Some(q)) => q,
        _ => return Err("Give the space once, with --quota.".into()),
    };
    quota.parse::<u32>().map_err(|_| format!("The space must be a whole number of megabytes, not “{quota}”."))?;
    let users = match (args.list("user"), args.has("all")) {
        (users, false) if !users.is_empty() => users,
        (users, true) if users.is_empty() => p.accounts()?.iter().map(|a| text(&a["user"])).collect(),
        _ => return Err("Give either --user or --all.".into()),
    };
    each(&users, |user| {
        let found = p.customer(user, "Email", "list_pops", &[("skip_main", "1")])?;
        let mailboxes: Vec<String> = rows(&found["data"]).iter().map(|m| text(&m["email"])).collect();
        each(&mailboxes, |address| {
            let done = p.customer(user, "Email", "edit_pop_quota", &[("email", address), ("quota", quota)])?;
            rows(&done["warnings"]).iter().for_each(|w| eprintln!("{address}: {}", text(w)));
            println!("{address}: changed.");
            Ok(())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records() {
        assert_eq!(record("", false, "192.0.2.1"), "v=spf1 +a +mx +ip4:192.0.2.1 ~all");
        assert_eq!(record("", false, "192.0.2.1"), panelkeel_proto::mail::usual_spf("192.0.2.1"));
        // The documented example.
        let policy = "v=spf1 +a +mx +ip4:192.0.2.0/24,-ip4:203.0.113.5,+ip6:2001:db8:1a34::/64";
        assert_eq!(
            record(policy, false, "192.0.2.1"),
            "v=spf1 +a +mx +ip4:192.0.2.1 +ip4:192.0.2.0/24 -ip4:203.0.113.5 +ip6:2001:db8:1a34::/64 ~all"
        );
        assert_eq!(record("mx,-all", true, "192.0.2.1"), "v=spf1 mx -all");
        assert_eq!(record("mx", true, "192.0.2.1"), "v=spf1 mx -all");
        assert_eq!(record("redirect=example.net", true, "192.0.2.1"), "v=spf1 redirect=example.net");
    }

    #[test]
    fn existing_records() {
        let (old, new) = ("v=spf1 a include:example.net -all", "v=spf1 +a +mx +ip4:192.0.2.1 ~all");
        let more = "v=spf1 a include:example.net +mx +ip4:192.0.2.1 -all";
        assert_eq!(extended(old, new), more);
        assert_eq!(extended("v=spf1 redirect=example.net", "v=spf1 +mx ~all"), "v=spf1 +mx redirect=example.net");
        let is = |records: &[&str], overwrite, preserve| {
            next(&records.iter().map(|r| r.to_string()).collect::<Vec<_>>(), new, overwrite, preserve)
        };
        assert_eq!(is(&[], false, false).unwrap().unwrap(), new);
        assert_eq!(is(&[old], false, true).unwrap(), None);
        assert_eq!(is(&[old], true, false).unwrap().unwrap(), new);
        assert_eq!(is(&[old], true, true).unwrap().unwrap(), more);
        assert_eq!(is(&[more], true, true).unwrap(), None, "nothing to do the second time");
        assert_eq!(is(&[old, new], true, false).unwrap().unwrap(), new);
        assert!(is(&[old, new], true, true).is_err());
    }
}
