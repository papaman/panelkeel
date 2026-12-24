//! Scripts that move accounts here from another server, and show the logs of that.

use super::{Arguments, Done, Panel, Script, rows, secret_line, text};
use std::time::Duration;

pub const SCRIPTS: &[Script] = &[
    Script {
        name: "transfer_accounts_as_root",
        folder: "scripts",
        usage: "--host=HOST --user=ACCOUNT [--user=ACCOUNT ...] [--session=NAME=VALUE ...] [--enqueue=NAME=VALUE ...]
Moves accounts from another server with this panel. The password of its root is read from standard input.
--session: for create_remote_root_transfer_session, such as port=2087 or tls_fingerprint=…
--enqueue: for enqueue_transfer_item, for each account.
--sshkey is refused: the servers speak over HTTPS.",
        run: as_root,
        values: &["host", "user", "sshkey", "enqueue", "session"],
        switches: &[],
    },
    Script {
        name: "transfer_account_as_user",
        folder: "scripts",
        usage: "--host=HOST --user=ACCOUNT [--session=NAME=VALUE ...] [--enqueue=NAME=VALUE ...]
Moves one account from another server with this panel. Its password is read from standard input.
--session: for create_remote_user_transfer_session. --enqueue: for enqueue_transfer_item.",
        run: as_user,
        values: &["host", "user", "enqueue", "session"],
        switches: &[],
    },
    Script {
        name: "view_transfer",
        folder: "bin",
        usage: "SESSION [LOG] [--overview]
Shows the log of a session that moves or restores accounts, until it ends.
LOG: master.log, master.error_log, or that of one item, such as item-AccountRemoteRoot_USER.
--overview: only how far it is.",
        run: view,
        values: &[],
        switches: &["overview"],
    },
];

/// The values of an option that passes parameters on. They replace ours with the same name.
fn passed<'a>(
    args: &'a Arguments,
    option: &'a str,
    ours: &[(&'a str, &'a str)],
) -> Result<Vec<(&'a str, &'a str)>, String> {
    let mut all = Vec::new();
    for given in args.all(option) {
        let (name, value) = given.split_once('=').ok_or_else(|| format!("--{option} needs a name and a value."))?;
        // Every user of the server can see arguments.
        if ["password", "api_token", "root_password", "sshkey_passphrase"].contains(&name) {
            return Err(format!("“{name}” cannot be an argument. The password is read from standard input."));
        }
        if ["host", "user", "localuser", "module", "transfer_session_id"].contains(&name) && option == "session"
            || ["user", "module", "transfer_session_id"].contains(&name)
        {
            return Err(format!("“{name}” cannot be given with --{option}."));
        }
        all.push((name, value));
    }
    let ours = ours.iter().filter(|(name, _)| !all.iter().any(|(n, _)| n == name)).copied().collect::<Vec<_>>();
    all.extend(ours);
    Ok(all)
}

fn as_root(p: &Panel, args: Arguments) -> Done {
    if args.value("sshkey").is_some() {
        return Err("--sshkey is not supported: the servers speak over HTTPS, with a password.".into());
    }
    let ours = [
        ("comm_transport", "https"),
        ("compressed", "1"),
        ("copy_reseller_privs", "0"),
        ("enable_custom_pkgacct", "0"),
        ("low_priority", "0"),
        ("restore_threads", "1"),
        ("transfer_threads", "1"),
        ("unencrypted", "0"),
        ("unrestricted_restore", "0"),
        ("use_backups", "0"),
        ("user", "root"),
    ];
    transfer(p, &args, "create_remote_root_transfer_session", &ours, "AccountRemoteRoot")
}

fn as_user(p: &Panel, args: Arguments) -> Done {
    if args.all("user").count() > 1 {
        return Err("Give one account. transfer_accounts_as_root moves several.".into());
    }
    let ours = [("unrestricted_restore", "0")];
    transfer(p, &args, "create_remote_user_transfer_session", &ours, "AccountRemoteUser")
}

fn transfer(p: &Panel, args: &Arguments, create: &str, ours: &[(&str, &str)], module: &str) -> Done {
    args.at_most(0)?;
    let host = args.value("host").ok_or("Give the other server with --host.")?;
    let users: Vec<&str> = args.all("user").collect();
    if users.is_empty() {
        return Err("Give the account with --user.".into());
    }
    let mut session = passed(args, "session", ours)?;
    let item = passed(args, "enqueue", &[])?;
    if users.len() > 1 && item.iter().any(|(name, _)| *name == "localuser") {
        return Err("“localuser” is for one account.".into());
    }
    let who = if module == "AccountRemoteRoot" { "root" } else { users[0] };
    let password = secret_line(&format!("Password of {who} at {host}: "))?;
    session.extend([("host", host), ("password", password.as_str())]);
    let made = p.server(create, &session)?;
    let id = text(&made["data"]["transfer_session_id"]);
    println!("Session: {id}");
    // With one account missing, none is moved.
    for user in &users {
        let mut item = item.clone();
        if !item.iter().any(|(name, _)| *name == "localuser") {
            item.push(("localuser", user));
        }
        item.extend([("transfer_session_id", id.as_str()), ("module", module), ("user", user)]);
        let done = p.server("enqueue_transfer_item", &item).map_err(|e| format!("{user}: {e}\nNothing was moved."))?;
        let note = text(&done["metadata"]["reason"]);
        if note != "OK" {
            eprintln!("{user}: {note}");
        }
    }
    p.server("start_transfer_session", &[("transfer_session_id", &id)])?;
    println!("This goes on if you stop the script. To see it again: view_transfer {id}");
    follow(p, &id, "master.log")?;
    outcome(p, &id)
}

fn state(p: &Panel, id: &str) -> Result<String, String> {
    let known = p.server("get_transfer_session_state", &[("transfer_session_id", id)])?;
    Ok(text(&known["data"]["state_name"]))
}

fn follow(p: &Panel, id: &str, log: &str) -> Done {
    let mut shown = 0;
    loop {
        // The state first: what is logged later than that is then not lost.
        let state = state(p, id)?;
        let known = p.server("fetch_transfer_session_log", &[("transfer_session_id", id), ("logfile", log)])?;
        let all = text(&known["data"]["log"]);
        print!("{}", all.get(shown..).unwrap_or_default());
        shown = all.len();
        // One that waits or rests may do so for days.
        if state != "RUNNING" {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// How the session stands. Fails if something in it did.
fn outcome(p: &Panel, id: &str) -> Done {
    let state = state(p, id)?;
    println!("The session “{id}” is {}.", state.to_ascii_lowercase());
    let mut failed = state == "FAILED";
    // Sessions that restore an archive have one item, and are not in this list.
    if id.starts_with('t') {
        let known = p.server("panelkeel_transfer_sessions", &[("transfer_session_id", id)])?;
        for item in rows(&known["data"]["sessions"][0]["items"]) {
            println!("{}: {} {}", text(&item["name"]), text(&item["state"]), text(&item["problem"]));
            failed |= item["state"] == "failed";
        }
    }
    if failed { Err("Not everything was done.".into()) } else { Ok(()) }
}

fn view(p: &Panel, args: Arguments) -> Done {
    args.at_most(2)?;
    let id = args.at(0).ok_or("Name a session, see --help.")?;
    // Documented: --overview changes nothing for one log.
    if let Some(log) = args.at(1) {
        return follow(p, id, log);
    }
    if !args.has("overview") {
        follow(p, id, "master.log")?;
    }
    outcome(p, id)
}
