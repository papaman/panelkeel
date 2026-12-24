//! UAPI `ServerInformation`: how the server is doing, for everyone who has an account.

use crate::{Ctx, Handled, Handler, unexpected};
use panelkeel_proto::server::{Op, Reply};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[("get_information", information)];

/// At this share of its limit something is reported as not fine. Undocumented.
const HIGH: u64 = 90;

fn row(name: &str, kind: &str, value: String, fine: bool, error: &str) -> Value {
    json!({ "name": name, "type": kind, "value": value, "status": fine as u8, "error": error, "version": "" })
}

fn information(c: &Ctx) -> Handled {
    let op = panelkeel_proto::Op::Server(Op::Overview { account: c.user.into() });
    let panelkeel_proto::Reply::Server(Reply::Overview { services, load, processors, memory, disks }) = c.call(op)?
    else {
        return Err(unexpected());
    };
    let mut rows = vec![];
    for s in services.into_iter().filter(|s| s.installed && s.enabled) {
        let fine = s.running && s.problem.as_deref().unwrap_or_default().is_empty();
        // Without the reason, which is for the administrator.
        let error = if fine { "" } else { "The service does not work." };
        rows.push(row(&s.name, "service", if fine { "up" } else { "down" }.into(), fine, error));
    }
    let text = format!("{:.2} ({processors} processors)", load[0]);
    rows.push(row("Server Load", "metric", text, load[0] <= f64::from(processors), ""));
    let share = |used: u64, all: u64| (used * 100).div_ceil(all.max(1));
    for (name, used, all) in [
        ("Memory Used", memory.total.saturating_sub(memory.available), memory.total),
        ("Swap", memory.swap_total.saturating_sub(memory.swap_free), memory.swap_total),
    ] {
        let percent = share(used, all);
        rows.push(row(name, "metric", format!("{percent}% ({used} of {all} kB)"), percent < HIGH, ""));
    }
    for d in disks {
        let name = format!("Disk {} ({})", d.device, d.mount);
        rows.push(row(&name, "device", format!("{}%", d.percent()), d.percent() < HIGH, ""));
    }
    Ok(Value::Array(rows))
}
