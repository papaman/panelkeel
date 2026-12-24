//! UAPI `Quota`: what the account uses of its disk limit.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::quota::{Op, Reply};
use serde_json::json;

pub const FUNCTIONS: &[(&str, Handler)] = &[("get_local_quota_info", local_quota_info), ("get_quota_info", quota_info)];

/// Bytes used, files, and the limit in megabytes. Usage is real even if the
/// kernel does not enforce the limit, and then a message says so.
pub(crate) fn usage(c: &Ctx) -> Result<(u64, u64, u64), Stop> {
    match c.call(panelkeel_proto::Op::Quota(Op::Usage { account: c.user.into() }))? {
        panelkeel_proto::Reply::Quota(Reply::Usage { bytes, files, limit_mb, unenforced }) => {
            if unenforced.is_some() && limit_mb.is_some() {
                c.notes.borrow_mut().push("This server does not enforce the disk limit.".into());
            }
            Ok((bytes, files, limit_mb.unwrap_or(0)))
        }
        _ => Err(unexpected()),
    }
}

fn quota_info(c: &Ctx) -> Handled {
    let (bytes, files, limit) = usage(c)?;
    let used = (bytes as f64 / 1048576.0 * 100.0).round() / 100.0;
    let under = limit == 0 || bytes < limit.saturating_mul(1 << 20);
    Ok(json!({
        "megabytes_used": used, "megabyte_limit": limit,
        "megabytes_remain": if limit == 0 { 0.0 } else { (limit as f64 - used).max(0.0) },
        "under_megabyte_limit": under as u8, "under_quota_overall": under as u8,
        // There is no limit on the number of files.
        "inodes_used": files, "inode_limit": 0, "inodes_remain": 0, "under_inode_limit": 1,
    }))
}

fn local_quota_info(c: &Ctx) -> Handled {
    let (bytes, files, limit) = usage(c)?;
    Ok(json!({
        "bytes_used": bytes, "byte_limit": limit.saturating_mul(1 << 20), "inodes_used": files, "inode_limit": 0,
    }))
}
