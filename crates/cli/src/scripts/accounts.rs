//! Scripts that create, suspend, remove and change accounts.

use super::{Arguments, Done, Panel, Script, each, rows, secret_line, text};
use serde_json::Value;
use std::io::Write;

pub const SCRIPTS: &[Script] = &[
    Script {
        name: "wwwacct",
        folder: "scripts",
        usage: "DOMAIN USER PASSWORD [QUOTA THEME IP CGI FRONTPAGE MAXFTP MAXSQL MAXPOP MAXLST MAXSUB BWLIMIT HASSHELL
    OWNER PLAN MAXPARK MAXADDON FEATURELIST CONTACTEMAIL USE_REGISTERED_NAMESERVERS LANGUAGE SPAMASSASSIN
    MAX_EMAILACCT_QUOTA SPAMBOX]
Creates an account. An empty argument (\"\") takes the package's value.
Other users can see the arguments of a command. With - as the password it is read from standard input.",
        run: create,
        values: &[],
        switches: &[],
    },
    Script {
        name: "suspendacct",
        folder: "scripts",
        usage: "ACCOUNT [\"REASON\"] [disallow] [--force] [--child-ok]
Suspends one account. With “disallow”, which needs a reason, only root can end the suspension.
--force accepts an account that is already suspended, and suspends it again.",
        run: suspend,
        values: &[],
        switches: &["child-ok", "force", "leave-ftp-accts-enabled"],
    },
    Script {
        name: "unsuspendacct",
        folder: "scripts",
        usage: "ACCOUNT [--child-ok]\nEnds the suspension of one account.",
        run: unsuspend,
        values: &[],
        switches: &["child-ok", "retain-service-proxies"],
    },
    Script {
        name: "removeacct",
        folder: "scripts",
        usage: "ACCOUNT [--force] [--child-ok] [--keep-remote-databases] [--keepdns]
Removes an account with all its files, databases and mail, and its DNS zones unless --keepdns is given. Asks first, unless --force is given.",
        run: remove,
        values: &[],
        switches: &["child-ok", "force", "keep-remote-databases", "keepdns"],
    },
    Script {
        name: "modify_accounts",
        folder: "scripts",
        usage: "--theme=NAME (--users=USER,USER | --all-users | --all-users-from-reseller=RESELLER)
Changes the theme that is saved for accounts.",
        run: modify_accounts,
        values: &["theme", "users", "all-users-from-reseller"],
        switches: &["all-users"],
    },
    Script {
        name: "modify_packages",
        folder: "scripts",
        usage: "--theme=NAME (--packages=NAME,NAME | --all-packages)\nChanges the theme that is saved for packages.",
        run: modify_packages,
        values: &["theme", "packages"],
        switches: &["all-packages"],
    },
];

/// Options about other servers, of which there are none.
fn no_other_servers(args: &Arguments) {
    if args.has("child-ok") {
        eprintln!("--child-ok had no effect: accounts are never on another server.");
    }
}

fn yes(name: &str, value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "y" | "1" => Ok(true),
        "n" | "0" => Ok(false),
        _ => Err(format!("{name} must be y or n, not “{value}”.")),
    }
}

/// The documented words for “no limit”.
fn limit(name: &str, value: &str, zero_is_unlimited: bool) -> Result<String, String> {
    match value.to_ascii_lowercase().as_str() {
        "unlimited" | "null" => Ok("unlimited".into()),
        v => match v.parse::<u64>() {
            Ok(0) if zero_is_unlimited => Ok("unlimited".into()),
            Ok(n) => Ok(n.to_string()),
            Err(_) => Err(format!("{name} must be a whole number or “unlimited”, not “{value}”.")),
        },
    }
}

/// What `modifyacct` has to change after `createacct`, which takes these values from the package only.
fn changes(args: &Arguments) -> Result<Vec<(&'static str, String)>, String> {
    let mut out = Vec::new();
    // Undocumented for 0 as MAXPARK: no aliases, unlike the others.
    for (place, name, zero) in [
        (3, "QUOTA", true),
        (8, "MAXFTP", true),
        (9, "MAXSQL", true),
        (10, "MAXPOP", true),
        (11, "MAXLST", true),
        (12, "MAXSUB", true),
        (17, "MAXPARK", false),
        (18, "MAXADDON", true),
        (24, "MAX_EMAILACCT_QUOTA", true),
    ] {
        if let Some(v) = args.at(place) {
            out.push((name, limit(name, v, zero)?));
        }
    }
    if let Some(v) = args.at(13) {
        // Undocumented: megabytes, as in packages. `modifyacct` counts bytes.
        let bytes = match limit("BWLIMIT", v, true)?.parse::<u64>() {
            Ok(mb) => mb.checked_mul(1 << 20).ok_or("BWLIMIT is too large.")?.to_string(),
            Err(_) => "unlimited".into(),
        };
        out.push(("BWLIMIT", bytes));
    }
    for (place, name) in [(6, "HASCGI"), (14, "HASSHELL")] {
        if let Some(v) = args.at(place) {
            out.push((name, if yes(name, v)? { "1" } else { "0" }.into()));
        }
    }
    for (place, name) in [(4, "RS"), (22, "LOCALE")] {
        if let Some(v) = args.at(place) {
            out.push((name, v.into()));
        }
    }
    Ok(out)
}

fn create(p: &Panel, args: Arguments) -> Done {
    args.at_most(26)?;
    let need = |place, name| args.at(place).ok_or_else(|| format!("Give the {name}, or use --help."));
    let (domain, user, given) = (need(0, "domain")?, need(1, "user name")?, need(2, "password")?);
    // Everything is read before the account exists.
    let changes = changes(&args)?;
    if args.at(5).map(|v| yes("IP", v)).transpose()? == Some(true) {
        return Err("Accounts with an address of their own are not available yet.".into());
    }
    let mut without_effect = Vec::new();
    for (place, name, usual) in
        [(21, "USE_REGISTERED_NAMESERVERS", false), (23, "SPAMASSASSIN", true), (25, "SPAMBOX", true)]
    {
        if let Some(v) = args.at(place)
            && yes(name, v)? != usual
        {
            without_effect.push(name);
        }
    }
    let password = if given == "-" { secret_line("Password of the new account: ")? } else { given.to_owned() };

    let mut params = vec![("domain", domain), ("username", user), ("password", &password), ("showpass", "0")];
    for (place, name) in [(15, "owner"), (16, "plan"), (19, "featurelist"), (20, "contactemail")] {
        params.extend(args.at(place).map(|v| (name, v)));
    }
    let made = p.server("createacct", &params)?;
    let mut wanted = vec![("user", user)];
    wanted.extend(changes.iter().map(|(k, v)| (*k, v.as_str())));
    // Without changes this only reads the settings.
    let changed = p
        .server("modifyacct", &wanted)
        .map_err(|e| format!("The account exists, but has its package's limits and settings. Changing them: {e}"))?;
    print!("{}", box_of(&made["data"], &changed["data"]["cpuser"], (given != "-").then_some(given)));
    // Also says what the server could not do, such as publishing the website.
    let known = ["New account", "Domain:", "Ip:", "UserName:", "HomeRoot:", "Package:", "NameServer:"];
    let raw = text(&made["metadata"]["output"]["raw"]);
    raw.lines().filter(|l| !known.iter().any(|k| l.starts_with(k))).for_each(|l| eprintln!("{l}"));
    for warning in rows(&changed["metadata"]["output"]["warnings"]) {
        eprintln!("{}", text(warning));
    }
    if !without_effect.is_empty() {
        eprintln!("Not applied by this version: {}", without_effect.join(", "));
    }
    Ok(())
}

/// The documented text about a new account.
fn box_of(made: &Value, account: &Value, password: Option<&str>) -> String {
    let line = "+===================================+\n";
    let of = |name: &str| text(&account[name]);
    let quota = match of("DISK_BLOCK_LIMIT").parse::<u64>() {
        Ok(kb) if kb > 0 => format!("{} MB", kb / 1024),
        _ => "unlimited".into(),
    };
    let rows = [
        ("Domain", of("DOMAIN")),
        ("Ip", format!("{} (n)", of("IP"))),
        ("HasCgi", if of("HASCGI") == "1" { "y" } else { "n" }.into()),
        ("UserName", of("USER")),
        ("PassWord", password.unwrap_or("(from standard input)").into()),
        ("CpanelMod", of("RS")),
        ("HomeRoot", "/home".into()),
        ("Quota", quota),
        ("NameServer1", text(&made["nameserver"])),
        ("NameServer2", text(&made["nameserver2"])),
        ("NameServer3", text(&made["nameserver3"])),
        ("NameServer4", text(&made["nameserver4"])),
        ("Contact Email", of("CONTACTEMAIL")),
        ("Package", of("PLAN")),
        ("Feature List", of("FEATURELIST")),
        ("Account Enhancements", "None".into()),
        ("Language", of("LOCALE")),
    ];
    let mut out = format!("{line}| New Account Info                  |\n{line}");
    for (name, value) in rows {
        out += format!("{name}: {value}").trim_end();
        out.push('\n');
    }
    out + line
}

fn suspend(p: &Panel, args: Arguments) -> Done {
    let user = args.account()?;
    // Undocumented: a word that is not “disallow” is refused, so that no reason is cut at a space.
    let lock = match args.at(2) {
        None => false,
        Some("disallow") if args.at(1).is_some() => true,
        Some("disallow") => return Err("“disallow” needs a reason before it.".into()),
        Some(other) => return Err(format!("“{other}” is not “disallow”. Put the reason in quotes.")),
    };
    args.at_most(3)?;
    if args.has("leave-ftp-accts-enabled") {
        return Err("FTP accounts cannot stay open while an account is suspended.".into());
    }
    let lock = if lock { "1" } else { "0" };
    let mut params = vec![("user", user), ("disallowun", lock)];
    params.extend(args.at(1).map(|r| ("reason", r)));
    if args.has("force") {
        let suspended = p.accounts()?.iter().any(|a| a["user"] == user && a["suspended"] == 1);
        if suspended {
            // The only way to replace the reason and to close again what may be open.
            p.server("unsuspendacct", &[("user", user)])?;
        }
    }
    p.server("suspendacct", &params)?;
    no_other_servers(&args);
    println!("{user}'s account has been suspended");
    Ok(())
}

fn unsuspend(p: &Panel, args: Arguments) -> Done {
    let user = args.account()?;
    args.at_most(1)?;
    p.server("unsuspendacct", &[("user", user)])?;
    no_other_servers(&args);
    if args.has("retain-service-proxies") {
        eprintln!("--retain-service-proxies had no effect: there are none here.");
    }
    println!("{user}'s account has been unsuspended");
    Ok(())
}

fn remove(p: &Panel, args: Arguments) -> Done {
    let user = args.account()?;
    args.at_most(1)?;
    if !p.accounts()?.iter().any(|a| a["user"] == user) {
        return Err(format!("There is no account “{user}”."));
    }
    if !args.has("force") {
        print!("Remove the account “{user}” with all its files, databases and mail? This is final. [y/N] ");
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer).map_err(|e| e.to_string())?;
        if !["y", "yes"].contains(&answer.trim().to_ascii_lowercase().as_str()) {
            println!();
            return Err("Nothing was removed.".into());
        }
    }
    let done =
        p.server("removeacct", &[("username", user), ("keepdns", if args.has("keepdns") { "1" } else { "0" })])?;
    no_other_servers(&args);
    if args.has("keep-remote-databases") {
        eprintln!("--keep-remote-databases had no effect: databases are never on another server.");
    }
    println!("{}", text(&done["metadata"]["reason"]));
    Ok(())
}

/// Exactly one of the ways to say which ones to change.
fn one_way(ways: &[bool]) -> Done {
    if ways.iter().filter(|w| **w).count() == 1 {
        return Ok(());
    }
    Err("Say in exactly one way which ones to change, see --help.".into())
}

fn modify_accounts(p: &Panel, args: Arguments) -> Done {
    args.at_most(0)?;
    let theme = args.value("theme").ok_or("“--theme” is required.")?;
    let (users, reseller) = (args.list("users"), args.value("all-users-from-reseller"));
    one_way(&[!users.is_empty(), args.has("all-users"), reseller.is_some()])?;
    let users = if users.is_empty() {
        let all = p.accounts()?;
        all.iter().filter(|a| reseller.is_none_or(|r| a["owner"] == r)).map(|a| text(&a["user"])).collect()
    } else {
        users
    };
    if users.is_empty() {
        return Err("There is no such account.".into());
    }
    each(&users, |user| {
        p.server("modifyacct", &[("user", user), ("RS", theme)])?;
        println!("{user}: the theme is “{theme}” now.");
        Ok(())
    })
}

fn modify_packages(p: &Panel, args: Arguments) -> Done {
    args.at_most(0)?;
    let theme = args.value("theme").ok_or("“--theme” is required.")?;
    let packages = args.list("packages");
    one_way(&[!packages.is_empty(), args.has("all-packages")])?;
    let known = p.server("listpkgs", &[])?;
    let known: Vec<String> = rows(&known["data"]["pkg"]).iter().map(|k| text(&k["name"])).collect();
    let chosen = if packages.is_empty() { known.clone() } else { packages };
    each(&chosen, |name| {
        // `editpkg` would make a package that does not exist.
        if !known.iter().any(|k| k == name) {
            return Err("There is no such package.".into());
        }
        p.server("editpkg", &[("name", name), ("cpmod", theme)])?;
        println!("{name}: the theme is “{theme}” now.");
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn args(line: &str) -> Arguments {
        Arguments { plain: line.split(' ').map(Into::into).collect(), ..Default::default() }
    }

    /// The documented example.
    #[test]
    fn positions() {
        let a = args(
            "example.com username luggage123456 123 jupiter n n n unlimited 4 6 8 10 unlimited n root default 10 10 \
             default a@example.com y en y 10",
        );
        let expected = [
            ("QUOTA", "123"),
            ("MAXFTP", "unlimited"),
            ("MAXSQL", "4"),
            ("MAXPOP", "6"),
            ("MAXLST", "8"),
            ("MAXSUB", "10"),
            ("MAXPARK", "10"),
            ("MAXADDON", "10"),
            ("MAX_EMAILACCT_QUOTA", "10"),
            ("BWLIMIT", "unlimited"),
            ("HASCGI", "0"),
            ("HASSHELL", "0"),
            ("RS", "jupiter"),
            ("LOCALE", "en"),
        ];
        assert_eq!(changes(&a).unwrap(), expected.map(|(k, v)| (k, v.to_owned())));
        assert_eq!(
            (a.at(15), a.at(16), a.at(19), a.at(20)),
            (Some("root"), Some("default"), Some("default"), Some("a@example.com"))
        );
    }

    #[test]
    fn values() {
        assert_eq!(changes(&args("d u p 0")).unwrap(), [("QUOTA", "unlimited".to_owned())]);
        assert!(changes(&args("d u p")).unwrap().is_empty());
        let traffic = |v: &str| changes(&args(&format!("d u p{}{v}", " ".repeat(11))));
        assert_eq!(traffic("2").unwrap(), [("BWLIMIT", "2097152".to_owned())]);
        assert!(traffic("99999999999999999").is_err() && traffic("-1").is_err() && traffic("x").is_err());
        assert!(yes("IP", "maybe").is_err());
    }

    #[test]
    fn text_about_a_new_account() {
        let account = json!({
            "DOMAIN": "example.com", "IP": "192.0.2.1", "HASCGI": "0", "USER": "username", "RS": "jupiter",
            "DISK_BLOCK_LIMIT": "125952", "PLAN": "default", "FEATURELIST": "default", "LOCALE": "en",
        });
        let out = box_of(&json!({ "nameserver": "a.example.net" }), &account, None);
        assert!(out.contains("\nIp: 192.0.2.1 (n)\nHasCgi: n\nUserName: username\nPassWord: (from standard input)\n"));
        assert!(out.contains("\nQuota: 123 MB\nNameServer1: a.example.net\nNameServer2:\n"));
        assert!(out.ends_with("Language: en\n+===================================+\n"));
    }
}
