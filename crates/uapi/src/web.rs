//! The hotlinks of UAPI `Mime`.

use crate::php::call;
use crate::{Ctx, Handled, unexpected};
use panelkeel_proto::web::{Hotlinks, Op, Reply};
use serde_json::{Value, json};

/// Replaces the protection of all the account's websites. Undocumented: which websites it is for.
pub(crate) fn add_hotlink(c: &Ctx) -> Handled {
    let p = c.params;
    let parts = |text: &str, by: &[char]| -> Vec<String> {
        text.split(by).map(str::trim).filter(|t| !t.is_empty()).map(str::to_owned).collect()
    };
    let hotlinks = Hotlinks {
        allowed: parts(p.required("urls")?, &['\n']),
        endings: parts(p.required("extensions")?, &[',']),
        target: p.required("redirect_url")?.into(),
        allow_direct: p.flag("allow_null")?.unwrap_or(false),
    };
    call(c, Op::SetHotlinks { account: c.user.into(), hotlinks: Some(hotlinks) })?;
    Ok(json!({}))
}

pub(crate) fn delete_hotlink(c: &Ctx) -> Handled {
    call(c, Op::SetHotlinks { account: c.user.into(), hotlinks: None })?;
    Ok(Value::Null)
}

/// Without protection it suggests one that lets the account's own websites show their files.
pub(crate) fn list_hotlinks(c: &Ctx) -> Handled {
    let Reply::Hotlinks(found) = call(c, Op::Hotlinks { account: c.user.into() })? else { return Err(unexpected()) };
    let on = found.is_some();
    let h = match found {
        Some(h) => h,
        None => {
            let account = crate::domains::account(c)?;
            let names = account.domains().into_iter().map(|(_, d, _)| d).filter(|d| !d.starts_with("*."));
            Hotlinks {
                allowed: names.flat_map(|d| [format!("https://{d}"), format!("https://www.{d}")]).collect(),
                endings: ["jpg", "jpeg", "gif", "png", "webp"].map(str::to_owned).into(),
                target: String::new(),
                allow_direct: true,
            }
        }
    };
    Ok(json!({
        "allow_null": h.allow_direct as u8, "extensions": h.endings.join(","), "redirect_url": h.target,
        "state": if on { "enabled" } else { "disabled" }, "urls": h.allowed,
    }))
}
