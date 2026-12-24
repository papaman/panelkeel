//! UAPI `ClamScanner`.

use crate::protection::call;
use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::files::Cure;
use panelkeel_proto::protection::*;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const SCANNER: &[(&str, Handler)] = &[
    ("check_disinfection_status", cured),
    ("disinfect_files", disinfect),
    ("get_scan_paths", areas),
    ("get_scan_status", status),
    ("list_infected_files", infected),
    ("start_scan", start),
];

/// Our own.
pub const MORE: &[(&str, Handler)] =
    &[("stop", |c| call(c, Op::StopScan { account: c.user.into() }).map(|_| Value::Null))];

fn last_scan(c: &Ctx) -> Result<Scan, Stop> {
    match call(c, Op::ScanStatus { account: c.user.into() })? {
        Reply::Scan(Some(scan)) => Ok(*scan),
        Reply::Scan(None) => Err("There was no scan yet.".into()),
        _ => Err(unexpected()),
    }
}

fn areas(c: &Ctx) -> Handled {
    let Reply::Areas(areas) = call(c, Op::ScanAreas { account: c.user.into() })? else { return Err(unexpected()) };
    let message = |a: &Area| match a {
        Area::Home => "Scan the entire home directory",
        Area::Mail => "Scan mail",
        Area::PublicHtml => "Scan the public web space",
        Area::PublicFtp => "Scan the public FTP space",
    };
    Ok(areas.iter().map(|a| json!({ "id": a, "message": message(a) })).collect())
}

fn start(c: &Ctx) -> Handled {
    let area = serde_json::from_value(c.params.required("scan_type")?.into())
        .map_err(|_| "“scan_type” must be one of home, mail, public_html, public_ftp.")?;
    call(c, Op::StartScan { account: c.user.into(), area })?;
    Ok(Value::Null)
}

fn status(c: &Ctx) -> Handled {
    let s = last_scan(c)?;
    // What the documentation has no place for.
    let more = json!({ "scan_type": s.area, "skipped_file_count": s.skipped, "problem": s.problem, "ended": s.ended });
    c.metadata.borrow_mut().insert("panelkeel".into(), more);
    Ok(json!({
        "current_file": s.current, "infected_files": s.found.iter().map(|(f, _)| f).collect::<Vec<_>>(),
        "scan_complete": s.ended.is_some() as u8, "scanned_file_count": s.files, "scanned_file_size": s.bytes,
        "time_started": s.started.to_string(), "total_file_count": s.total_files, "total_file_size_MiB": s.total_bytes >> 20,
    }))
}

fn infected(c: &Ctx) -> Handled {
    Ok(last_scan(c)?.found.iter().map(|(file, virus)| json!({ "file": file, "virus_type": virus })).collect())
}

fn disinfect(c: &Ctx) -> Handled {
    const WRONG: &str =
        "“actions” must be a JSON object with files, and one of cleanse_mailbox, delete, quarantine, ignore for each.";
    let actions: BTreeMap<String, Cure> = serde_json::from_str(c.params.required("actions")?).map_err(|_| WRONG)?;
    match call(c, Op::Disinfect { account: c.user.into(), actions })? {
        // There is no queue: it is done when this answers.
        Reply::Log(log) => Ok(json!({ "log": log, "task_id": "" })),
        _ => Err(unexpected()),
    }
}

fn cured(c: &Ctx) -> Handled {
    let scan = last_scan(c)?;
    if scan.cured.is_empty() {
        return Err("Nothing was done with infected files since the last scan.".into());
    }
    let first = match c.params.text("last_id") {
        None => 0,
        Some(text) => text.parse::<usize>().map_err(|_| "“last_id” must be a number.")?,
    };
    let steps = scan.cured.iter().enumerate().map(|(n, (file, state, message))| {
        json!({ "id": n + 1, "type": "step", "file": file, "state": state, "message": message })
    });
    let end = json!({ "id": scan.cured.len() + 1, "type": "done", "state": "success", "message": "" });
    let details: Vec<Value> = steps.chain([end]).skip(first).collect();
    Ok(json!({ "details": details, "status": "done", "log": scan.log }))
}
