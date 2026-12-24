//! The choices of one account about its websites, for its backups: PHP and hotlinks.

use super::{Choices, change, check_hotlinks, checked, for_customers, known, line, pool_checked};
use crate::backup::{Move, Notes};
use crate::{Inner, domains, system};
use panelkeel_proto::backup::Outcome;

const MODULE: &str = "PHP";

pub(crate) type Copy = Choices;

/// Nothing if everything is as the server has it.
pub(crate) fn export<S: system::System>(p: &Inner<S>, user: &str) -> Option<Copy> {
    let mine = p.store.state.web.accounts.get(user)?;
    let chosen = !mine.settings.is_empty() || !mine.websites.is_empty() || mine.hotlinks.is_some();
    chosen.then(|| mine.clone())
}

/// A stored value has quotes where PHP's files need them, and the check adds them again.
fn bare(name: &str, value: &str) -> String {
    let text = format!("{name} = {value}");
    line(&text).map_or(String::new(), |(_, v)| v.to_owned())
}

/// After the domains, because the websites belong to them. The `.user.ini` of a website comes with the files.
pub(crate) fn import<S: system::System>(p: &mut Inner<S>, to: &Move, copy: Copy, notes: &mut Notes) {
    let mut new = Choices::default();
    for (name, value) in copy.settings {
        let shown = format!("The PHP setting “{}”", name.escape_debug());
        let value = known(&name).and_then(|s| for_customers(s).and_then(|()| checked(s, &bare(&name, &value))));
        if let Some(value) = notes.failure(MODULE, &shown, value) {
            new.settings.insert(name, value);
        }
    }
    let installed = p.system.php_versions();
    let websites: Vec<String> = domains::websites(p, &to.user).into_iter().map(|w| w.name).collect();
    let now = p.store.state.web.accounts.get(&to.user).cloned().unwrap_or_default();
    for (name, mut own) in copy.websites {
        if !websites.contains(&name) {
            let text =
                format!("“{}” is not a website of the account, so its choices are left out.", name.escape_debug());
            notes.add(MODULE, Outcome::Skipped, text);
            continue;
        }
        if let Some(v) = own.version.take_if(|v| !installed.contains(v)) {
            let text = format!("PHP {} is not installed here, so {name} has the server's version.", v.escape_debug());
            notes.add(MODULE, Outcome::Altered, text);
        }
        if to.options.restricted {
            // More processes for one website are fewer for everyone else.
            if !own.pool.is_empty() {
                let text = format!("The archive is not trusted, so {name} keeps the limits for PHP that it has here.");
                notes.add(MODULE, Outcome::Altered, text);
            }
            own.pool = now.websites.get(&name).map(|w| w.pool.clone()).unwrap_or_default();
        } else {
            own.pool.settings.iter_mut().for_each(|(n, s)| s.value = bare(n, &s.value));
            let what = format!("The limits for PHP of {name}");
            own.pool = notes.failure(MODULE, &what, pool_checked(own.pool)).unwrap_or_default();
        }
        new.websites.insert(name, own);
    }
    if let Some(mut h) = copy.hotlinks
        && notes.failure(MODULE, "The hotlink protection", check_hotlinks(&mut h)).is_some()
    {
        new.hotlinks = Some(h);
    }
    if notes.failure(MODULE, "The settings of the websites", change(p, &to.user, |c| *c = new)).is_some() {
        notes.add(MODULE, Outcome::Restored, "PHP versions, PHP settings and the hotlink protection were restored.");
    }
}
