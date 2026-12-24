//! Copies of the mail that passes, for each domain. Exim writes them as the
//! account, one folder for each kind and day; this part removes the old ones.
//! Also the list of what the spam filter looks for.

use super::*;
use panelkeel_proto::mail::Stream;
use std::fs;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;

/// Undocumented. A hundred years, so that no date runs over.
const MOST_DAYS: i64 = 36_500;

fn allowed<S: system::System>(p: &Inner<S>) -> Result<(), Failure> {
    if p.store.state.settings.flag(&ARCHIVE) {
        return Ok(());
    }
    reject("The archiving of mail is switched off on this server.")
}

pub(super) fn read<S: system::System>(p: &Inner<S>, account: &str) -> Result<Reply, Failure> {
    allowed(p)?;
    let (m, domains) = (p.mail_of(account), domains_of(&p.store.state, account));
    let dirs = domains.iter().map(|d| (d.clone(), format!("{ARCHIVES}/{d}"))).collect();
    let used = p.system.mail_usage(&p.mail_owner(account)?, dirs);
    let size = |d: &str| used.iter().find(|u| u.address == d).map_or(0, |u| u.bytes);
    let row = |d: String| (d.clone(), m.archives.get(&d).cloned().unwrap_or_default(), size(&d));
    Ok(Reply::Archives {
        domains: domains.into_iter().map(row).collect(),
        default: m.archive_default.clone(),
        lists: crate::lists::System::lists(&p.system).installed(),
    })
}

pub(super) fn set<S: system::System>(
    p: &mut Inner<S>,
    account: &str,
    domains: Option<Vec<String>>,
    keep: BTreeMap<Stream, Option<i64>>,
) -> Result<Reply, Failure> {
    allowed(p)?;
    let domains = domains.map(|all| all.iter().map(|d| p.own_domain(account, d)).collect::<Result<Vec<_>, _>>());
    let domains = domains.transpose()?;
    p.change_mail(account, |m| {
        let change = |archive: &mut Archive| {
            for (kind, days) in &keep {
                match days {
                    Some(days) => archive.insert(*kind, (*days).clamp(-1, MOST_DAYS)),
                    None => archive.remove(kind),
                };
            }
        };
        match domains {
            None => change(&mut m.archive_default),
            Some(all) => all.into_iter().for_each(|d| change(m.archives.entry(d).or_default())),
        }
        m.archives.retain(|_, a| !a.is_empty());
        Ok(())
    })?;
    read(p, account)
}

impl<S: system::System> crate::Panel<S> {
    /// Removes what was kept for long enough.
    pub fn clean_archives(&self) {
        let (cleaner, work) = {
            let p = self.lock();
            if p.system.mail_host().is_none() {
                return;
            }
            let mut work = vec![];
            for (user, m) in &p.store.state.mail.accounts {
                let Ok(owner) = p.mail_owner(user) else { continue };
                for (domain, archive) in &m.archives {
                    work.extend(archive.iter().map(|(k, days)| (owner.clone(), domain.clone(), *k, *days)));
                }
            }
            (p.system.archive_cleaner(), work)
        };
        let today = chrono::Utc::now().date_naive();
        for (owner, domain, kind, days) in work.into_iter().filter(|w| w.3 > 0) {
            // The folders have the day of Greenwich, like their names say it elsewhere.
            let Some(first) = today.checked_sub_days(chrono::Days::new(days as u64)) else { continue };
            if let Err(e) = cleaner(&owner, &domain, kind.name(), &first.format("%Y-%m-%d").to_string()) {
                panelkeel_log::error!("mail: the archive of {domain} could not be cleaned: {e}");
            }
        }
    }
}

// ---- the spam filter's rules ----

const UPDATED: &str = "/var/lib/spamassassin";
const BROUGHT: &str = "/usr/share/spamassassin";

pub(super) fn spam_rules() -> io::Result<Vec<SpamTest>> {
    // Rules from an update take the place of those of the package.
    let versions = fs::read_dir(UPDATED).into_iter().flatten().flatten();
    let updates = versions.map(|e| e.path().join("updates_spamassassin_org")).filter(|d| d.is_dir()).max();
    let dir = updates.unwrap_or_else(|| BROUGHT.into());
    let mut names: Vec<_> = fs::read_dir(dir)?.flatten().map(|e| e.path()).collect();
    names.retain(|p| p.extension().is_some_and(|e| e == "cf"));
    names.sort();
    let mut text = String::new();
    for path in names {
        // Updates belong to the filter's user, who must not lead root anywhere else.
        let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32;
        let Ok(file) = fs::OpenOptions::new().read(true).custom_flags(flags).open(path) else { continue };
        let mut bytes = vec![];
        file.take(8 << 20).read_to_end(&mut bytes)?;
        text += &String::from_utf8_lossy(&bytes);
        text += "\n";
    }
    Ok(tests(&text))
}

fn tests(text: &str) -> Vec<SpamTest> {
    const KINDS: &[&str] = &["body", "rawbody", "full", "header", "uri", "meta", "mimeheader"];
    let mut found: BTreeMap<String, SpamTest> = BTreeMap::new();
    let mut scores: BTreeMap<&str, f64> = BTreeMap::new();
    for line in text.lines() {
        let mut words = line.split_whitespace();
        let (Some(word), Some(name)) = (words.next(), words.next()) else { continue };
        if word == "score" {
            // One for all cases, or four: here the second counts, with the network and without learning.
            let given: Vec<f64> = words.map_while(|w| w.parse().ok()).collect();
            if let Some(score) = given.get(1).filter(|_| given.len() == 4).or(given.first()) {
                scores.insert(name, *score);
            }
        } else if KINDS.contains(&word) && !name.starts_with("__") {
            // Those with two lines in front only help other rules.
            let program = words.next().is_some_and(|w| w.starts_with("eval:"));
            // The filter's own default, and that for rules on trial.
            let score = if name.starts_with("T_") { 0.01 } else { 1.0 };
            found.insert(name.into(), SpamTest { name: name.into(), kind: word.into(), program, score });
        }
    }
    for test in found.values_mut() {
        test.score = scores.get(&*test.name).copied().unwrap_or(test.score);
    }
    found.into_values().collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn rules_have_their_scores() {
        let text = "body  A_B /x/i\nheader C eval:check()\n  meta __D (A)\nmeta T_E A_B\nfull F /y/\n# body G /x/\n\
                    score A_B 1 2.5 3 4\nscore C -0.5 # why\nscore F 0\nscore NONE 9\n";
        let all: Vec<_> = super::tests(text).into_iter().map(|t| (t.name, t.kind, t.program, t.score)).collect();
        let row = |n: &str, k: &str, p, s| (n.to_owned(), k.to_owned(), p, s);
        let wanted = [
            row("A_B", "body", false, 2.5),
            row("C", "header", true, -0.5),
            row("F", "full", false, 0.0),
            row("T_E", "meta", false, 0.01),
        ];
        assert_eq!(all, wanted);
    }
}
