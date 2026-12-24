//! API 2 `Cron`. No newer interface to cron jobs is documented.

use crate::{Ctx, Stop, api2, unexpected};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, cron::*};
use serde_json::{Value, json};

pub(crate) const API2: &[(&str, api2::Handler)] = &[
    ("add_line", |c| changed(c, Work::Add(job(c)?), true)),
    ("edit_line", |c| {
        let at = match (c.params.text("linekey"), number(c, "commandlinenumber")?) {
            (Some(key), None) => At::Key(key.into()),
            // Documented: as `listcron` counts.
            (None, Some(n)) => At::Job(n),
            (None, None) => return Err("Use “linekey” or “commandlinenumber” to say which cron job.".into()),
            _ => return Err("Use either “linekey” or “commandlinenumber”, not both.".into()),
        };
        changed(c, Work::Edit { at, job: job(c)? }, true)
    }),
    ("fetchcron", fetch),
    ("get_email", |c| {
        let email = lines(c)?.into_iter().find_map(|l| match l.what {
            What::Variable { name, value } if name == "MAILTO" => Some(value),
            _ => None,
        });
        // Without one, cron writes to the account's own mailbox. Undocumented.
        Ok(vec![json!({ "email": email.unwrap_or_default() })])
    }),
    ("listcron", list),
    ("remove_line", |c| {
        // Documented: the line of the file, as `fetchcron` counts, not the number of the job.
        // `linekey` is our own addition. It cannot meet another job after a change.
        let at = match c.params.text("linekey") {
            Some(key) => At::Key(key.into()),
            None => At::Line(number(c, "line")?.ok_or("The “line” parameter is missing.")?),
        };
        changed(c, Work::Remove(at), false)
    }),
    ("set_email", |c| {
        // An empty address turns the messages off. Undocumented.
        let email = c.params.get("email").ok_or("The “email” parameter is missing.")?.trim().to_owned();
        let mut rows = changed(c, Work::Email(email.clone()), false)?;
        rows[0]["email"] = json!(email);
        Ok(rows)
    }),
];

fn work(c: &Ctx, work: Work) -> Result<Reply, Stop> {
    match c.call(AnyOp::Cron(Op { account: c.user.into(), work }))? {
        AnyReply::Cron(reply) => Ok(reply),
        _ => Err(unexpected()),
    }
}

fn lines(c: &Ctx) -> Result<Vec<Line>, Stop> {
    match work(c, Work::List)? {
        Reply::Lines(lines) => Ok(lines),
        _ => Err(unexpected()),
    }
}

fn number(c: &Ctx, name: &str) -> Result<Option<usize>, Stop> {
    let read = |n: &str| n.parse().map_err(|_| format!("“{name}” must be a positive number.").into());
    c.params.text(name).map(read).transpose()
}

fn job(c: &Ctx) -> Result<Job, Stop> {
    let field = |name| c.params.required(name).map(str::to_owned);
    Ok(Job {
        minute: field("minute")?,
        hour: field("hour")?,
        day: field("day")?,
        month: field("month")?,
        weekday: field("weekday")?,
        command: field("command")?,
    })
}

fn changed(c: &Ctx, what: Work, with_key: bool) -> api2::Rows {
    let Reply::Changed(key) = work(c, what)? else { return Err(unexpected()) };
    let mut row = json!({ "status": 1, "statusmsg": "crontab installed" });
    if with_key {
        row["linekey"] = json!(key);
    }
    Ok(vec![row])
}

fn times(job: &Job) -> Value {
    json!({
        "minute": job.minute, "hour": job.hour, "day": job.day, "month": job.month,
        "weekday": job.weekday, "command": job.command,
    })
}

fn fetch(c: &Ctx) -> api2::Rows {
    let mut count = 0;
    let row = |l: Line| {
        let mut row = match l.what {
            What::Job(job) => {
                count += 1;
                let mut row = times(&job);
                row["type"] = json!("command");
                row["commandnumber"] = json!(count);
                row
            }
            What::Variable { name, value } => json!({ "type": "variable", "key": name, "value": value }),
            // The documentation has no field for the text of the other two.
            What::Comment(text) => json!({ "type": "comment", "value": text }),
            What::Other(text) => json!({ "type": "unknown", "value": text }),
        };
        row["line"] = json!(l.line);
        row["linekey"] = json!(l.key);
        row
    };
    Ok(lines(c)?.into_iter().map(row).collect())
}

fn list(c: &Ctx) -> api2::Rows {
    let mut rows = Vec::new();
    for l in lines(c)? {
        let What::Job(job) = l.what else { continue };
        let mut row = times(&job);
        let safe = job.command.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        row["command_htmlsafe"] = json!(safe.replace('"', "&quot;").replace('\'', "&#39;"));
        row["count"] = json!(rows.len() + 1);
        row["linekey"] = json!(l.key);
        rows.push(row);
    }
    // As in the documentation's example: the number that the next job gets.
    rows.push(json!({ "count": rows.len() + 1 }));
    Ok(rows)
}
