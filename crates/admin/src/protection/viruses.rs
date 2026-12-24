//! What the administrator decides about the virus scanner. There are no
//! published functions for this, so these are our own.

use super::call;
use crate::{Ctx, Handled, Stop, data, unexpected};
use panelkeel_proto::protection::*;
use serde_json::json;
use std::collections::BTreeSet;

fn answer(reply: Reply) -> Handled {
    match reply {
        Reply::Viruses(v) => data(json!({
            "installed": v.installed as u8, "running": v.running as u8, "scan_mail": v.mail as u8,
            "scan_paths": v.areas, "accounts": v.own,
        })),
        _ => Err(unexpected()),
    }
}

/// Names with commas between them. An empty text means none.
fn areas(c: &Ctx) -> Result<Option<BTreeSet<Area>>, Stop> {
    let Some(text) = c.params.get("scan_paths") else { return Ok(None) };
    let names = text.split(',').map(str::trim).filter(|n| !n.is_empty());
    let all = names.map(|n| serde_json::from_value(n.into())).collect::<Result<_, _>>();
    Ok(Some(all.map_err(|_| "“scan_paths” can have home, mail, public_html and public_ftp.")?))
}

pub fn show(c: &Ctx) -> Handled {
    answer(call(c, Op::Viruses)?)
}

pub fn set(c: &Ctx) -> Handled {
    let (mail, areas) = (c.params.flag("scan_mail")?, areas(c)?);
    if mail.is_none() && areas.is_none() {
        return Err("Give “scan_mail” or “scan_paths”.".into());
    }
    answer(call(c, Op::SetViruses { mail, areas })?)
}

/// Without `scan_paths`, the account gets what holds for all.
pub fn set_account(c: &Ctx) -> Handled {
    answer(call(c, Op::SetScanAreas { account: c.params.required("user")?.into(), areas: areas(c)? })?)
}
