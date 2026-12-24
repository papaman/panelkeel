//! Scripts for the scheduled backup and for the queue of accounts to restore.

use super::{Arguments, Done, Panel, Script, rows, text};
use panelkeel_proto::backup::{Op, Stage};
use serde_json::Value;

pub const SCRIPTS: &[Script] = &[
    Script {
        name: "backup",
        folder: "bin",
        usage: "[--debug] [--force]
Backs up all accounts that take part, by the settings for scheduled backups, in the background.
--debug stays until the end and shows the log. --force: also what is not due today.
--allow-override is refused: archives have one form here.",
        run: back_up,
        values: &[],
        switches: &["debug", "force", "allow-override"],
    },
    Script {
        name: "backup_restore_manager",
        folder: "bin",
        usage: "ACTION [NAME=VALUE ...]
add user=USER restore_point=YYYY-MM-DD [destid=ID] [mail_config=1] [mysql=1] [subdomains=1]
delete user=USER
delete_finished user=USER start_time=SECONDS
activate, is_active, state, list, list_active, list_finished
delete_all_pending, delete_all_finished, delete_all_failed, delete_all_regardless
“list” has what waits and what is in work. give_ip=1 is refused.",
        run: queue,
        values: &[],
        switches: &[],
    },
];

fn back_up(p: &Panel, args: Arguments) -> Done {
    args.at_most(0)?;
    if args.has("allow-override") {
        return Err("--allow-override is not supported: archives have one form here.".into());
    }
    let op = Op::Run { force: args.has("force") };
    if !args.has("debug") {
        let id = crate::jobs::start(p.0, op).map_err(|e| e.to_string())?;
        println!("The backup has started as job {id}.");
        return Ok(());
    }
    let job = crate::jobs::follow(p.0, op).map_err(|e| e.to_string())?;
    match job.stage {
        Stage::Failed => Err(job.problem),
        _ => {
            print!("{}{}", job.problem, if job.problem.is_empty() { "" } else { "\n" });
            Ok(())
        }
    }
}

/// The documented words, their functions, and what each needs.
const ACTIONS: &[(&str, &str, &[&str])] = &[
    ("activate", "restore_queue_activate", &[]),
    ("add", "restore_queue_add_task", &["user", "restore_point"]),
    ("delete", "restore_queue_clear_pending_task", &["user"]),
    ("delete_all_failed", "restore_queue_clear_all_failed_tasks", &[]),
    ("delete_all_finished", "restore_queue_clear_all_completed_tasks", &[]),
    ("delete_all_pending", "restore_queue_clear_all_pending_tasks", &[]),
    ("delete_all_regardless", "restore_queue_clear_all_tasks", &[]),
    ("delete_finished", "restore_queue_clear_completed_task", &["user", "start_time"]),
    ("is_active", "restore_queue_is_active", &[]),
    ("list", "restore_queue_list_pending", &[]),
    ("list_active", "restore_queue_list_active", &[]),
    ("list_finished", "restore_queue_list_completed", &[]),
    ("state", "restore_queue_state", &[]),
];

fn queue(p: &Panel, args: Arguments) -> Done {
    let (named, words): (Vec<&str>, Vec<&str>) = args.plain.iter().map(String::as_str).partition(|a| a.contains('='));
    let [word] = words[..] else { return Err("Give exactly one action, see --help.".into()) };
    let action = ACTIONS.iter().find(|a| a.0 == word);
    let (word, function, needed) = action.ok_or_else(|| format!("There is no action “{word}”, see --help."))?;
    let named: Vec<(&str, &str)> = named.iter().filter_map(|a| a.split_once('=')).collect();
    if let Some(missing) = needed.iter().find(|n| !named.iter().any(|(name, value)| name == *n && !value.is_empty())) {
        return Err(format!("“{word}” needs {missing}=…, see --help."));
    }
    const OPTIONS: &[&str] = &["destid", "give_ip", "mail_config", "mysql", "subdomains"];
    let fits = |name: &str| needed.contains(&name) || (*word == "add" && OPTIONS.contains(&name));
    if let Some((wrong, _)) = named.iter().find(|(name, _)| !fits(name)) {
        return Err(format!("“{word}” has no option “{wrong}”, see --help."));
    }
    let answer = p.server(function, &named).map_err(|e| format!("result = 0\nreason = {e}"))?;
    let data = &answer["data"];
    match *word {
        "is_active" => println!("is_active={}", text(&data["is_active"])),
        "state" => {
            println!("is_active={}", text(&data["is_active"]));
            for part in ["pending", "completed", "active"] {
                println!("start [{part}]");
                rows(&data[part]).iter().for_each(entry);
                println!("end [{part}]");
            }
        }
        _ => rows(&data["restore_job"]).iter().for_each(entry),
    }
    if *word == "list" {
        rows(&p.server("restore_queue_list_active", &[])?["data"]["restore_job"]).iter().for_each(entry);
    }
    println!("result = 1\nreason = {}", text(&answer["metadata"]["reason"]));
    Ok(())
}

fn entry(job: &Value) {
    // A finished one has two parts.
    let task = job.get("restore_job").unwrap_or(job);
    println!("======[ {} ]==============================", text(&task["user"]));
    let line = |(name, value): (&String, &Value)| println!("{name} = {}", text(value));
    task["options"].as_object().into_iter().flatten().for_each(line);
    println!("restore_point = {}", text(&task["restore_point"]));
    // The log has a script of its own, view_transfer.
    let status = job["status_info"].as_object().into_iter().flatten();
    status.filter(|(name, _)| *name != "log").for_each(line);
}
