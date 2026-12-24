//! Whom an account keeps away from its websites, and which of them have no
//! application firewall, for its backups. Second factors are never in an archive.

use super::{MOST_BLOCKED, publish};
use crate::backup::{Move, Notes};
use crate::{Inner, domains, reject, system};
use ipnet::IpNet;
use panelkeel_proto::Failure;
use panelkeel_proto::backup::Outcome;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const MODULE: &str = "Security";

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Copy {
    blocked: BTreeSet<IpNet>,
    /// Websites without the firewall.
    waf_off: BTreeSet<String>,
}

pub(crate) fn export<S: system::System>(p: &Inner<S>, user: &str) -> Copy {
    let s = &p.store.state.security;
    Copy {
        blocked: s.blocked.get(user).cloned().unwrap_or_default(),
        waf_off: s.waf.off.get(user).cloned().unwrap_or_default(),
    }
}

/// After the domains, because the websites belong to them.
pub(crate) fn import<S: system::System>(p: &mut Inner<S>, to: &Move, mut copy: Copy, notes: &mut Notes) {
    let websites: Vec<String> = domains::websites(p, &to.user).into_iter().map(|w| w.name).collect();
    copy.waf_off.retain(|name| {
        let there = websites.contains(name);
        if !there {
            let text = format!("“{}” is not a website of the account, so its choice is left out.", name.escape_debug());
            notes.add(MODULE, Outcome::Skipped, text);
        }
        there
    });
    let (blocked, off) = (copy.blocked.len(), copy.waf_off.len());
    if notes.failure(MODULE, "Blocked visitors and ModSecurity", replace(p, &to.user, copy)).is_some()
        && blocked + off > 0
    {
        let text = format!("{blocked} addresses are blocked, and ModSecurity is off for {off} websites, as before.");
        notes.add(MODULE, Outcome::Restored, text);
    }
}

fn replace<S: system::System>(p: &mut Inner<S>, user: &str, new: Copy) -> Result<(), Failure> {
    if new.blocked.len() > MOST_BLOCKED {
        return reject(format!("An account can block at most {MOST_BLOCKED} networks."));
    }
    let set = |p: &mut Inner<S>, all: Copy| {
        p.save(|s| {
            let s = &mut s.security;
            s.blocked.insert(user.into(), all.blocked);
            s.waf.off.insert(user.into(), all.waf_off);
            s.blocked.retain(|_, b| !b.is_empty());
            s.waf.off.retain(|_, o| !o.is_empty());
        })
    };
    let before = export(p, user);
    set(p, new)?;
    if let Err(e) = publish(p, user) {
        set(p, before)?;
        return Err(e);
    }
    Ok(())
}
