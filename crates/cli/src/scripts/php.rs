//! Scripts for the versions of PHP and the files of the websites.

use super::{Arguments, Done, Panel, Script, each, rows, text};
use serde_json::{Value, json};

pub const SCRIPTS: &[Script] = &[
    Script {
        name: "mass_change_php_setting",
        folder: "scripts",
        usage: "FROM TO [--dryrun] [--verbose]
Moves every website that has chosen the PHP version FROM to TO, such as ea-php82 ea-php84.
Websites that follow the server's default stay with it, whatever it is. FROM can be “inherit”, for exactly those.
--dryrun shows what would change.",
        run: change_all,
        values: &[],
        switches: &["dryrun", "verbose"],
    },
    Script {
        name: "show_php_settings",
        folder: "scripts",
        usage: "\nShows the PHP version and the limits of every website.",
        run: show,
        values: &[],
        switches: &[],
    },
    Script {
        name: "php_fpm_config",
        folder: "scripts",
        usage: "--rebuild [--domain=DOMAIN] | --check [--json]
--rebuild writes the files of PHP and of the web server again, for one website's account or for all.
Changes that were made in these files by hand are lost: the panel's functions are the place for settings.
--check lists the websites with their limits.
--convert_all does nothing: every website uses PHP-FPM here.",
        run: pools,
        values: &["domain"],
        switches: &["rebuild", "check", "json", "convert_all"],
    },
    Script {
        name: "rebuildhttpdconf",
        folder: "scripts",
        usage: "\nWrites the web server's files of all accounts again and loads them, after a test.
Without a restart the documented script leaves the old files in use. Here they are loaded at once.
--preview and --nolock are refused.",
        run: rebuild_all,
        values: &[],
        switches: &[],
    },
    Script {
        name: "rebuild_phpconf",
        folder: "bin",
        usage: "--default=VERSION [--dryrun] | --current | --available
Sets the PHP version of websites that have not chosen one, such as ea-php84.
A handler, as in --ea-php84=cgi, cannot be chosen: PHP runs only through PHP-FPM here.",
        run: default,
        values: &["default"],
        switches: &["current", "available", "dryrun", "errors"],
    },
];

fn websites(p: &Panel) -> Result<Vec<Value>, String> {
    Ok(rows(&p.server("php_get_vhost_versions", &[])?["data"]["versions"]).to_vec())
}

fn follows(site: &Value) -> bool {
    site["phpversion_source"][0]["system_default"] == 1
}

/// The choice behind the website's version.
fn chosen(site: &Value) -> String {
    if follows(site) { "inherit".into() } else { text(&site["version"]) }
}

fn choose(p: &Panel, domain: &str, version: &str) -> Done {
    p.server("php_set_vhost_versions", &[("version", version), ("vhost", domain)]).map(drop)
}

fn installed(p: &Panel) -> Result<Vec<String>, String> {
    let known = p.server("php_get_installed_versions", &[])?;
    Ok(rows(&known["data"]["versions"]).iter().map(text).collect())
}

fn change_all(p: &Panel, args: Arguments) -> Done {
    args.at_most(2)?;
    let (Some(from), Some(to)) = (args.at(0), args.at(1)) else {
        return Err("Give two versions, see --help.".into());
    };
    // A version that is gone can still be left behind, but nothing can move to it.
    if to != "inherit" && !installed(p)?.iter().any(|v| v == to) {
        return Err(format!("PHP “{to}” is not installed."));
    }
    let sites = websites(p)?;
    let sites: Vec<String> = sites.iter().filter(|s| chosen(s) == from).map(|s| text(&s["vhost"])).collect();
    let dry = args.has("dryrun");
    let done = each(&sites, |domain| {
        if !dry {
            choose(p, domain, to)?;
        }
        if dry || args.has("verbose") {
            println!("{domain}: {from} -> {to}");
        }
        Ok(())
    });
    println!("Websites with {from}: {}.{}", sites.len(), if dry { " Nothing was changed." } else { "" });
    done
}

fn describe(site: &Value) -> String {
    let pool = &site["php_fpm_pool_parms"];
    format!(
        "{}: {}{} (account {}, processes {}, requests {}, idle seconds {})",
        text(&site["vhost"]),
        text(&site["version"]),
        if follows(site) { ", the server's default" } else { "" },
        text(&site["account"]),
        text(&pool["pm_max_children"]),
        text(&pool["pm_max_requests"]),
        text(&pool["pm_process_idle_timeout"]),
    )
}

fn show(p: &Panel, args: Arguments) -> Done {
    args.at_most(0)?;
    websites(p)?.iter().for_each(|s| println!("{}", describe(s)));
    Ok(())
}

/// The server's default is set to what it is, which writes the files of all accounts in one step.
fn rebuild_all(p: &Panel, args: Arguments) -> Done {
    args.at_most(0)?;
    let now = text(&p.server("php_get_system_default_version", &[])?["data"]["version"]);
    p.server("php_set_system_default_version", &[("version", &now)])?;
    println!("The files of all websites were written, tested and loaded.");
    Ok(())
}

fn pools(p: &Panel, args: Arguments) -> Done {
    args.at_most(0)?;
    let domain = args.value("domain");
    if domain.is_some() && !args.has("rebuild") {
        return Err("--domain belongs to --rebuild.".into());
    }
    if args.has("json") && !args.has("check") {
        return Err("--json belongs to --check.".into());
    }
    match (args.has("rebuild"), args.has("check"), args.has("convert_all")) {
        (true, false, false) => match domain {
            None => rebuild_all(p, args),
            Some(domain) => {
                let sites = websites(p)?;
                let site = sites.iter().find(|s| s["vhost"] == domain);
                choose(p, domain, &chosen(site.ok_or_else(|| format!("There is no website “{domain}”."))?))?;
                println!("The files were written, tested and loaded.");
                Ok(())
            }
        },
        (false, true, false) => {
            let sites = websites(p)?;
            if args.has("json") {
                // Undocumented: its form.
                println!("{}", json!({ "websites": sites }));
            } else {
                sites.iter().for_each(|s| println!("{}", describe(s)));
                println!("Websites: {}. The panel writes their files itself, so none can be left over.", sites.len());
            }
            Ok(())
        }
        (false, false, true) => {
            println!("Nothing was done: every website uses PHP-FPM here.");
            Ok(())
        }
        _ => Err("Give exactly one of --rebuild, --check and --convert_all.".into()),
    }
}

fn default(p: &Panel, args: Arguments) -> Done {
    args.at_most(0)?;
    let current = || Ok::<_, String>(text(&p.server("php_get_system_default_version", &[])?["data"]["version"]));
    match (args.value("default"), args.has("current"), args.has("available")) {
        (Some(version), false, false) => {
            if !installed(p)?.iter().any(|v| v == version) {
                return Err(format!("PHP “{version}” is not installed."));
            }
            let old = current()?;
            println!("default: {old} -> {version}");
            if args.has("dryrun") {
                println!("Nothing was changed.");
                return Ok(());
            }
            p.server("php_set_system_default_version", &[("version", version)]).map(drop)
        }
        (None, true, false) => {
            println!("DEFAULT PHP: {}", current()?);
            installed(p)?.iter().for_each(|v| println!("{v} HANDLER: php-fpm"));
            Ok(())
        }
        (None, false, true) => {
            installed(p)?.iter().for_each(|v| println!("{v}: php-fpm"));
            Ok(())
        }
        _ => Err("Give exactly one of --default, --current and --available, see --help.".into()),
    }
}
