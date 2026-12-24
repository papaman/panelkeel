//! `manage_hooks` and `hook`.

use crate::{Arguments, call};
use anyhow::{Context, bail};
use panelkeel_proto::Reply as AnyReply;
use panelkeel_proto::hooks::{FUNCTIONS, Hook, Kind, New, Op, Reply};

const HELP: &str = "\
Usage: manage_hooks add script|module CODE [OPTION...]
       manage_hooks delete script|module CODE [OPTION...]
       manage_hooks describe script|module CODE
       manage_hooks list [--output=HUMAN|JSON]

CODE is the absolute path of a script, or the name of a Perl module below
/var/cpanel/perl5/lib. Without --manual, it is asked for its hooks: a script
with the argument --describe, a module with its subroutine “describe”.

  --manual            take the hook from these options instead
  --category --event  what the hook belongs to, such as Whostmgr and Accounts::Create
  --stage             pre or post
  --action            an argument for the script, or the subroutine of the module
  --blocking          1: the hook can refuse the event (only in the stage pre)
  --escalateprivs     1: run as root after a function of an account (scripts only)
  --weight            its place; lower runs first
  --check             run this first, and the hook only if it succeeds
  --rollback          run this when a later hook refuses the event
";

fn op(op: Op) -> anyhow::Result<Reply> {
    match call(panelkeel_proto::Op::Hooks(op))? {
        AnyReply::Hooks(r) => Ok(r),
        _ => bail!("the panel sent an unexpected answer"),
    }
}

pub fn manage(args: &[String]) -> anyhow::Result<()> {
    let known = ["category", "event", "stage", "weight", "check", "rollback", "action", "output", "exectype"];
    let args = Arguments::read(args, &known, &["manual", "blocking", "escalateprivs", "help"])?;
    // The documentation lists the action as an option too. That word also has another meaning, so the first word counts.
    let mut words = args.words.iter().map(String::as_str);
    let action = words.next().or(args.get("action")).unwrap_or("fullhelp");
    if args.flag("help") || matches!(action, "help" | "fullhelp") {
        print!("{HELP}");
        return Ok(());
    }
    if action == "list" {
        return list(args.get("output").unwrap_or("HUMAN"));
    }
    if !["add", "delete", "describe"].contains(&action) {
        bail!("there is no action “{action}”, see manage_hooks fullhelp");
    }
    let kind = match words.next() {
        Some("script") => Kind::Script,
        Some("module") => Kind::Module,
        _ => bail!("say “script” or “module” after “{action}”"),
    };
    let code = words.next().context("name the script or the module")?;
    if let Some(more) = words.next() {
        bail!("“{more}” is one word too many");
    }
    if args.get("exectype").is_some_and(|e| e != if kind == Kind::Script { "script" } else { "module" }) {
        bail!("--exectype says something else than the command");
    }
    let hooks = if args.flag("manual") {
        vec![by_hand(&args, kind, code)?]
    } else {
        match op(Op::Describe { kind, code: code.into() }) {
            Ok(Reply::Described(hooks)) => hooks,
            Ok(_) => bail!("the panel sent an unexpected answer"),
            // Documented: the options count if there is no description.
            Err(why) if args.get("category").is_some() && args.get("event").is_some() => {
                eprintln!("warn: {why:#}");
                vec![by_hand(&args, kind, code)?]
            }
            Err(why) => return Err(why),
        }
    };
    match action {
        "describe" => println!("{}", serde_json::to_string_pretty(&hooks.iter().map(described).collect::<Vec<_>>())?),
        "add" => {
            let mut failed = false;
            for new in hooks {
                let name = format!("{}::{}", new.category, new.event);
                match op(Op::Add(new)) {
                    Ok(Reply::Added { hook, notes }) => {
                        println!("Added hook for {name} to hooks registry");
                        notes.iter().chain(&unknown_function(&hook)).for_each(|n| println!("warn: {n}"));
                    }
                    Ok(_) => bail!("the panel sent an unexpected answer"),
                    Err(why) => {
                        eprintln!("{name} ({}): {why:#}", kind_name(kind));
                        failed = true;
                    }
                }
            }
            if failed {
                bail!("not every hook was added");
            }
        }
        _ => {
            let Reply::Hooks(all) = op(Op::List)? else { bail!("the panel sent an unexpected answer") };
            for old in hooks {
                let name = format!("{}::{}", old.category, old.event);
                let same = |h: &&Hook| {
                    (&h.category, &h.event, &h.stage, h.kind, &h.hook)
                        == (&old.category, &old.event, &old.stage, old.kind, &old.hook)
                };
                let hook = all.iter().find(same).with_context(|| format!("there is no such hook for {name}"))?;
                op(Op::Remove { id: hook.id.clone() })?;
                println!("Deleted hook {} for {name} in hooks registry", hook.hook);
            }
        }
    }
    Ok(())
}

fn by_hand(args: &Arguments, kind: Kind, code: &str) -> anyhow::Result<New> {
    let hook = match (kind, args.get("action")) {
        (_, None) => code.to_owned(),
        (Kind::Script, Some(argument)) => format!("{code} {argument}"),
        (Kind::Module, Some(subroutine)) => format!("{code}::{subroutine}"),
    };
    Ok(New {
        category: args.required("category")?,
        event: args.required("event")?,
        stage: args.required("stage")?,
        kind,
        hook,
        check: args.get("check").map(Into::into),
        rollback: args.get("rollback").map(Into::into),
        blocking: args.flag("blocking"),
        escalate: args.flag("escalateprivs"),
        weight: args.get("weight").map(|w| w.parse().context("--weight must be a whole number")).transpose()?,
        notes: String::new(),
    })
}

/// The broker does not know the functions, because it does not run them.
fn unknown_function(h: &Hook) -> Option<String> {
    let (api, name) = h.event.split_once("::").filter(|_| h.category == FUNCTIONS)?;
    let name = name.replacen("::", "/", 1);
    let known = match api {
        "UAPI" => panelkeel_uapi::functions().any(|f| f == name),
        "Api2" => panelkeel_uapi::api2::functions().any(|f| f == name),
        // The broker says that already.
        _ => true,
    };
    (!known).then(|| format!("this server has no function {} yet, so the hook will not run", h.event))
}

fn kind_name(kind: Kind) -> &'static str {
    match kind {
        Kind::Script => "script",
        Kind::Module => "module",
    }
}

/// Under the names that `describe` uses.
fn described(h: &New) -> serde_json::Value {
    let mut out = serde_json::json!({
        "category": h.category, "event": h.event, "stage": h.stage, "hook": h.hook, "exectype": kind_name(h.kind),
        "blocking": h.blocking as u8, "escalateprivs": h.escalate as u8,
    });
    for (name, value) in [("check", &h.check), ("rollback", &h.rollback)] {
        if let Some(value) = value {
            out[name] = value.as_str().into();
        }
    }
    out
}

fn list(format: &str) -> anyhow::Result<()> {
    let Reply::Hooks(hooks) = op(Op::List)? else { bail!("the panel sent an unexpected answer") };
    match format {
        "JSON" => println!("{}", panelkeel_admin::hooks::nested(&hooks)),
        "HUMAN" => human(&hooks),
        _ => bail!("--output must be HUMAN or JSON"),
    }
    Ok(())
}

/// As in the documentation's example.
fn human(hooks: &[Hook]) {
    for of_category in hooks.chunk_by(|a, b| a.category == b.category) {
        println!("{}:", of_category[0].category);
        for of_event in of_category.chunk_by(|a, b| a.event == b.event) {
            println!("   {}:", of_event[0].event);
            for (n, h) in of_event.iter().enumerate() {
                if n > 0 {
                    println!("      --");
                }
                println!("      stage: {}", h.stage);
                if h.kind == Kind::Script {
                    println!("      escalateprivs: {}", h.escalate as u8);
                }
                println!("      weight: {}\n      id: {}\n      exectype: {}", h.weight, h.id, kind_name(h.kind));
                println!("      hook: {}", h.hook);
                for (name, value) in [("check", &h.check), ("rollback", &h.rollback)] {
                    if let Some(value) = value {
                        println!("      {name}: {value}");
                    }
                }
                if h.blocking {
                    println!("      blocking: 1");
                }
                if !h.enabled {
                    println!("      disabled: 1");
                }
            }
        }
    }
}

/// Runs the hooks of an event, as if it had happened.
pub fn raise(args: &[String]) -> anyhow::Result<()> {
    let args = Arguments::read(args, &["category", "event", "stage"], &["help"])?;
    if args.flag("help") {
        println!("Usage: hook --category=CATEGORY --event=EVENT --stage=pre|post");
        return Ok(());
    }
    let (category, event, stage) = (args.required("category")?, args.required("event")?, args.required("stage")?);
    match op(Op::Raise { category, event, stage })? {
        Reply::Raised { hooks: 0 } => println!("There is no hook for this event and stage."),
        // Their results are in the log, as after a real event.
        Reply::Raised { hooks } => println!("Hooks that ran: {hooks}"),
        _ => bail!("the panel sent an unexpected answer"),
    }
    Ok(())
}
