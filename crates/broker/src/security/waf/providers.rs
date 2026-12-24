//! Rules for the firewall that come from other providers.
//!
//! The program that sees the network fetches them. Here they are checked,
//! kept in a new folder for each version, and tested by Apache before use.

use super::{PROGRAMS, State, WafHit, pattern, pieces};
use crate::{Inner, Panel, internal, now, reject, system, validate};
use panelkeel_proto::Failure;
use panelkeel_proto::protection::{RULE_SETS, Reply, RuleSetAbout, RuleSetState, shown_hit};
use panelkeel_proto::watch::{Answer, Question, RuleSet};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::LazyLock;
use std::{fs, mem};

const FOLDER: &str = "modsec_vendor_configs";
const UPDATE_EVERY: i64 = 24 * 3600;
const UPDATE_AGAIN: i64 = 3600;
const MOST_PROVIDERS: usize = 20;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Kept {
    about: RuleSetAbout,
    pub(super) on: bool,
    follow: bool,
    /// Paths of the rules inside the set.
    files: Vec<String>,
    /// The next look at the provider's address.
    next: i64,
}

impl Kept {
    /// The documented names of its files.
    pub(super) fn names<'a>(&'a self, id: &'a str) -> impl Iterator<Item = String> + 'a {
        self.files.iter().map(move |f| format!("{FOLDER}/{id}/{f}"))
    }

    fn state(&self) -> RuleSetState {
        RuleSetState { about: self.about.clone(), on: self.on, follow: self.follow }
    }

    /// The checksum tells one version from another, whatever the provider calls them.
    fn folder(&self) -> String {
        format!("{RULE_SETS}/{}/{}", self.about.id, self.about.md5)
    }
}

impl State {
    /// Where a file of another provider is. Only for names that this state holds.
    pub(super) fn provider_path(&self, file: &str) -> Option<String> {
        let (id, name) = file.strip_prefix(FOLDER)?.strip_prefix('/')?.split_once('/')?;
        let kept = self.providers.get(id)?;
        kept.files.iter().any(|f| f == name).then(|| format!("{}/{name}", kept.folder()))
    }
}

/// Everything that rules need, and nothing that writes, includes or starts something.
const DIRECTIVES: &[&str] = &[
    "secrule",
    "secaction",
    "secmarker",
    "seccomponentsignature",
    "secdefaultaction",
    "seccollectiontimeout",
    "secruleremovebyid",
    "secruleremovebymsg",
    "secruleremovebytag",
    "secruleupdateactionbyid",
    "secruleupdatetargetbyid",
    "secruleupdatetargetbymsg",
    "secruleupdatetargetbytag",
    "<ifmodule",
    "</ifmodule>",
    "<ifversion",
    "</ifversion>",
    "<location",
    "</location>",
    "<locationmatch",
    "</locationmatch>",
];
/// It would send visitors' requests to another server.
static PROXY: LazyLock<Regex> = LazyLock::new(|| pattern(r"(^|[^a-z0-9_])proxy\s*:"));
/// These read files, or ask an address each time Apache starts.
static FILES: LazyLock<Regex> = LazyLock::new(|| {
    pattern(r#"(?i)@(?:pmf|pmfromfile|ipmatchf|ipmatchfromfile|validatedtd|validateschema|gsblookup)\b([^"']*)"#)
});

fn check_path(path: &str) -> Result<(), String> {
    let good = |part: &str| {
        !part.is_empty()
            && !part.starts_with('.')
            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    };
    if path.len() <= 200 && path.split('/').count() <= 6 && path.split('/').all(good) {
        return Ok(());
    }
    Err(format!("The name “{}” cannot be used for a file.", path.escape_debug()))
}

fn check_rules(path: &str, text: &str, all: &BTreeSet<&str>) -> Result<(), String> {
    let wrong = |why: String| Err(format!("“{path}” cannot be used: {why}"));
    if text.contains(|c: char| c.is_control() && !"\n\t".contains(c)) {
        return wrong("it holds control characters.".into());
    }
    // As Apache reads it: first the lines are joined, then it looks for comments.
    for line in text.replace("\\\n", "").lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let name = line.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();
        if !DIRECTIVES.contains(&name.as_str()) {
            return wrong(format!("the directive “{}” is not one for rules.", name.escape_debug()));
        }
        let small = line.to_ascii_lowercase();
        if let Some(bad) = PROGRAMS.find(&small).or_else(|| PROXY.find(&small)) {
            return wrong(format!("“{}” runs programs or asks other servers.", bad.as_str().escape_debug()));
        }
        let folder = path.rsplit_once('/').map_or(String::new(), |(f, _)| format!("{f}/"));
        for list in FILES.captures_iter(line).flat_map(|c| c.get(1)).flat_map(|m| m.as_str().split_whitespace()) {
            if !all.contains(format!("{folder}{list}").as_str()) {
                return wrong(format!("it reads “{}”, which is not in the set.", list.escape_debug()));
            }
        }
    }
    Ok(())
}

/// Checks everything again, because it comes from outside.
fn check(set: &RuleSet) -> Result<(), String> {
    let a = &set.about;
    let good = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    if a.id.is_empty() || a.id.len() > 64 || !a.id.bytes().all(good) {
        return Err("The name of this set cannot be used.".into());
    }
    if a.id.eq_ignore_ascii_case(super::VENDOR) {
        return Err("The operating system already brings the set with this name, and updates it.".into());
    }
    if a.md5.len() != 32 || !a.md5.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("The set has no valid checksum.".into());
    }
    for (what, text) in [("name", &a.name), ("homepage", &a.homepage), ("address", &a.url), ("version", &a.version)] {
        validate::line(what, text, 500)?;
    }
    for address in [&a.homepage, &a.report_url, &a.archive] {
        // They become links on a screen.
        if !(address.is_empty() || address.starts_with("https://") || address.starts_with("http://")) {
            return Err("An address in the description does not begin with https://.".into());
        }
    }
    if a.description.len() > 4000 {
        return Err("The description is too long.".into());
    }
    let all: BTreeSet<&str> = set.files.iter().map(|(path, _)| path.as_str()).collect();
    for (path, text) in &set.files {
        check_path(path)?;
        if path.ends_with(".conf") {
            check_rules(path, text, &all)?;
        }
    }
    Ok(())
}

impl<S: system::System> Panel<S> {
    fn fetch(&self, url: &str, rules: bool) -> Result<RuleSet, Failure> {
        let asked = Question::RuleSet { url: url.into(), rules };
        let set = match self.machine().ask(&asked).map_err(internal("ask for the rules"))? {
            Answer::RuleSet(Ok(set)) => *set,
            Answer::RuleSet(Err(why)) => return reject(why),
            _ => return Err(internal("ask for the rules")(io::ErrorKind::InvalidData.into())),
        };
        check(&set).map_err(Failure::Rejected)?;
        if rules && !set.files.iter().any(|(path, _)| path.ends_with(".conf")) {
            return reject("There are no rules in this set.");
        }
        Ok(set)
    }

    pub(crate) fn preview_rules(&self, url: &str) -> Result<Reply, Failure> {
        self.lock().waf_ready()?;
        let about = self.fetch(url, false)?.about;
        let inner = self.lock();
        let kept = inner.store.state.security.waf.providers.get(&about.id);
        Ok(Reply::RuleSet { installed: kept.is_some(), on: kept.is_some_and(|k| k.on), about: Box::new(about) })
    }

    pub(crate) fn add_rules(&self, url: &str, on: bool) -> Result<Reply, Failure> {
        self.lock().waf_ready()?;
        let set = self.fetch(url, true)?;
        let mut inner = self.lock();
        let s = &inner.store.state.security.waf;
        if s.providers.keys().any(|id| id.eq_ignore_ascii_case(&set.about.id)) {
            return reject("A set of rules with this name is already installed.");
        }
        if s.providers.len() >= MOST_PROVIDERS {
            return reject(format!("At most {MOST_PROVIDERS} sets of rules are possible."));
        }
        // Whether updates begin turned on is undocumented. Old rules protect less every day.
        let kept = inner.use_rules(set, on, true)?;
        Ok(Reply::RuleSet { installed: true, on, about: Box::new(kept.about) })
    }

    pub(crate) fn update_rules(&self, url: &str) -> Result<Reply, Failure> {
        let known = |inner: &Inner<S>| {
            let all = &inner.store.state.security.waf.providers;
            all.values().find(|k| k.about.url == url).cloned()
        };
        if known(&self.lock()).is_none() {
            return reject("No set of rules came from this address.");
        }
        let set = self.fetch(url, true)?;
        let mut inner = self.lock();
        let Some(old) = known(&inner) else { return reject("The set was removed in the meantime.") };
        let new = inner.use_rules(set, old.on, old.follow)?;
        let names = |k: &Kept| k.names(&k.about.id).collect();
        Ok(Reply::RuleSetUpdated { now: Box::new(new.state()), before: names(&old), after: names(&new) })
    }

    /// Every day, without anybody asking.
    pub(crate) fn follow_rules(&self) {
        let due: Vec<Kept> = {
            let inner = self.lock();
            let all = inner.store.state.security.waf.providers.values();
            all.filter(|k| k.follow && k.next <= now()).cloned().collect()
        };
        for kept in due {
            let id = kept.about.id.clone();
            let done = self.fetch(&kept.about.url, false).and_then(|set| {
                let same = set.about.md5 == kept.about.md5;
                if same { Ok(()) } else { self.update_rules(&kept.about.url).map(|_| ()) }
            });
            if let Err(e) = &done {
                panelkeel_log::warn!("the firewall's rules “{id}” were not updated: {e:?}");
            }
            let next = now() + if done.is_ok() { UPDATE_EVERY } else { UPDATE_AGAIN };
            let result = self.lock().save(|s| {
                if let Some(kept) = s.security.waf.providers.get_mut(&id) {
                    kept.next = next;
                }
            });
            if let Err(e) = result {
                panelkeel_log::error!("cannot remember when to update the rules “{id}”: {e:?}");
            }
        }
    }

    /// Shows a report about a rule, and sends it if `send` is set.
    pub(crate) fn report_rule(&self, rows: &[u64], about: [&str; 3], send: bool) -> Result<Reply, Failure> {
        let [email, kind, message] = about;
        validate::email(email).map_err(Failure::Rejected)?;
        validate::line("type", kind, 200).map_err(Failure::Rejected)?;
        if message.is_empty() || message.len() > 10_000 {
            return reject("The message must have 1 to 10000 characters.");
        }
        let (url, mut report) = self.lock().rule_report(rows)?;
        report["email"] = email.into();
        report["type"] = kind.into();
        report["message"] = message.into();
        if send {
            let question = Question::Report { url, report: report.clone() };
            match self.machine().ask(&question).map_err(internal("send the report"))? {
                Answer::Report(Ok(())) => {}
                Answer::Report(Err(why)) => return reject(format!("The report was not delivered. {why}")),
                _ => return Err(internal("send the report")(io::ErrorKind::InvalidData.into())),
            }
        }
        Ok(Reply::Report(report))
    }
}

impl<S: system::System> Inner<S> {
    /// Puts a checked set into use, or changes nothing.
    fn use_rules(&mut self, set: RuleSet, on: bool, follow: bool) -> Result<Kept, Failure> {
        let id = set.about.id.clone();
        let files = set.files.iter().map(|(path, _)| path.clone()).filter(|p| p.ends_with(".conf")).collect();
        let kept = Kept { about: set.about, on, follow, files, next: now() + UPDATE_EVERY };
        self.system.waf_keep(&kept.folder(), &set.files).map_err(internal("write the rules"))?;
        let before = self.store.state.security.waf.providers.clone();
        // First turned on in any case, or the mistakes of a set that is off would show only later.
        let mut result = self.waf_change(|s| _ = s.providers.insert(id.clone(), Kept { on: true, ..kept.clone() }));
        if result.is_ok() && !on {
            result = self.waf_change(|s| _ = s.providers.insert(id, kept.clone()));
            if result.is_err() {
                self.waf_change(|s| _ = mem::replace(&mut s.providers, before))?;
            }
        }
        self.clean_rules();
        result.map(|()| kept)
    }

    /// Removes old versions, and those that Apache refused.
    fn clean_rules(&mut self) {
        let used: Vec<String> = self.store.state.security.waf.providers.values().map(Kept::folder).collect();
        if let Err(e) = self.system.waf_clean(&used) {
            panelkeel_log::warn!("old rules of the firewall are still there: {e}");
        }
    }

    pub(crate) fn rule_sets(&self) -> Result<Reply, Failure> {
        self.waf_ready()?;
        Ok(Reply::RuleSets(self.store.state.security.waf.providers.values().map(Kept::state).collect()))
    }

    fn known_rules(&self, id: &str) -> Result<(), Failure> {
        self.waf_ready()?;
        if self.store.state.security.waf.providers.contains_key(id) {
            return Ok(());
        }
        if id == super::VENDOR {
            return reject("This set belongs to the operating system, which updates it. It can be turned off.");
        }
        reject("There is no set of rules with this name.")
    }

    pub(crate) fn remove_rules(&mut self, id: &str) -> Result<Reply, Failure> {
        self.known_rules(id)?;
        let start = format!("{FOLDER}/{id}/");
        self.waf_change(|s| {
            s.providers.remove(id);
            s.inactive.retain(|f| !f.starts_with(&start));
            s.used.retain(|f, _| !f.starts_with(&start));
            s.waiting.retain(|f, _| !f.starts_with(&start));
        })?;
        self.clean_rules();
        Ok(Reply::Done)
    }

    pub(crate) fn follow_rule_set(&mut self, id: &str, on: bool) -> Result<Reply, Failure> {
        self.known_rules(id)?;
        self.save(|s| {
            if let Some(kept) = s.security.waf.providers.get_mut(id) {
                kept.follow = on;
            }
        })?;
        Ok(Reply::Done)
    }

    /// Where a report about these entries of the log goes, and the part of it that the log holds.
    fn rule_report(&self, rows: &[u64]) -> Result<(String, Value), Failure> {
        self.waf_ready()?;
        let all = self.waf_hits()?;
        // The newest is first and has the highest number.
        let entry = |row: u64| {
            let place = all.len().checked_sub(usize::try_from(row).ok()?)?;
            Some((row, all.get(place)?))
        };
        let chosen: Option<Vec<(u64, &WafHit)>> = rows.iter().map(|row| entry(*row)).collect();
        let Some(chosen) = chosen.filter(|c| !c.is_empty()) else {
            return reject("The log has no entry with this number.");
        };
        let first = chosen[0].1;
        if chosen.iter().any(|(_, h)| (h.id, &h.file) != (first.id, &first.file)) {
            return reject("All entries must be about the same rule.");
        }
        let mut providers = self.store.state.security.waf.providers.values();
        let of = providers.find(|k| first.file.starts_with(&format!("{RULE_SETS}/{}/", k.about.id)));
        let Some(kept) = of.filter(|k| !k.about.report_url.is_empty()) else {
            return reject("The provider of this rule does not take reports.");
        };
        // The entry can be about an older version, so the rule is looked for in all files.
        let mut text = String::new();
        for file in &kept.files {
            let rules =
                self.system.waf_file(&format!("{}/{file}", kept.folder())).map_err(internal("read the rules"))?;
            if let Some(rule) = pieces(&rules).into_iter().find(|p| p.id == Some(first.id)) {
                text = rule.text;
                break;
            }
        }
        // As documented for reports: a little different from the function that lists the log.
        let hit = |(row, h): &(u64, &WafHit)| {
            let mut hit = shown_hit(*row, h, true);
            for name in ["file_exists", "reportable"] {
                hit.as_object_mut().and_then(|o| o.remove(name));
            }
            hit["timezone"] = h.offset_minutes.to_string().into();
            hit
        };
        let hits: Vec<Value> = chosen.iter().map(hit).collect();
        Ok((kept.about.report_url.clone(), json!({ "hits": hits, "rule_text": text })))
    }
}

// ---- the real system ----

pub(crate) fn keep(folder: &Path, files: &[(String, String)]) -> io::Result<()> {
    if folder.exists() {
        // The checksum is the same, so the rules are too.
        return Ok(());
    }
    let new = folder.with_extension("new");
    if new.exists() {
        // Left by a try that stopped halfway.
        fs::remove_dir_all(&new)?;
    }
    let mut dir = fs::DirBuilder::new();
    dir.recursive(true).mode(0o755).create(&new)?;
    for (name, text) in files {
        let path = new.join(name);
        path.parent().map(|p| dir.create(p)).transpose()?;
        fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(path)?.write_all(text.as_bytes())?;
    }
    fs::rename(new, folder)
}

/// The place holds a folder for each provider, with one for each version.
pub(crate) fn clean(place: &Path, used: &[String]) -> io::Result<()> {
    let list = |path: &Path| -> io::Result<Vec<_>> { fs::read_dir(path)?.map(|e| Ok(e?.path())).collect() };
    if !place.exists() {
        return Ok(());
    }
    for provider in list(place)? {
        for version in list(&provider)? {
            if !used.iter().any(|u| Path::new(u) == version) {
                fs::remove_dir_all(version)?;
            }
        }
        if list(&provider)?.is_empty() {
            fs::remove_dir(provider)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(files: &[(&str, &str)]) -> RuleSet {
        let about = RuleSetAbout { id: "Acme".into(), md5: "0".repeat(32), ..Default::default() };
        RuleSet { about, files: files.iter().map(|(a, b)| ((*a).into(), (*b).into())).collect() }
    }

    #[test]
    fn a_set_can_hold_only_rules() {
        let lists = ("a/bad.data", "Include /etc/passwd\n");
        let good = "# x \\\nInclude /etc/passwd\n<IfModule mod_x.c>\nSecRule ARGS \"@pmFromFile bad.data\" \\\n \"id:1,deny\"\n</IfModule>\n";
        check(&set(&[lists, ("a/x.conf", good)])).unwrap();
        for bad in [
            "Include /etc/passwd",
            "SecAuditLog \"|/bin/sh\"",
            "SecRule ARGS \"@pmFromFile /etc/passwd\" \"id:1\"",
            "SecRule ARGS \"@pmFromFile ../bad.data\" \"id:1\"",
            "SecRule ARGS '@pmf https://rules.example/list' \"id:1\"",
            "SecRule ARGS \"@pmFrom\\\nFile /etc/passwd\" \"id:1\"",
            "SecRule ARGS x \"id:1,exec :/tmp/x\"",
            "SecRule ARGS x \"id:1,proxy:http://other.example/\"",
            "SecRuleUpdateActionById 1 \"ex\\\nec:/tmp/x\"",
            "SecRuleScript x.lua",
            "<Directory />",
            "SecMarker a\rInclude x",
        ] {
            assert!(check(&set(&[lists, ("a/x.conf", bad)])).is_err(), "{bad}");
        }
        for path in ["../x.conf", "/x.conf", "a//x.conf", ".x.conf", "a b.conf", "a/\n.conf"] {
            assert!(check(&set(&[(path, "")])).is_err(), "{path}");
        }
        let mut owasp = set(&[]);
        owasp.about.id = "owasp".into();
        assert!(check(&owasp).is_err());
        let mut script = set(&[]);
        script.about.homepage = "javascript:alert(1)".into();
        assert!(check(&script).is_err());
    }

    #[test]
    fn only_versions_in_use_stay() {
        let dir = tempfile::tempdir().unwrap();
        let place = dir.path().join("providers");
        let at = |v: &str| place.join("Acme").join(v);
        let files = [("a/x.conf".to_owned(), "SecMarker A\n".to_owned())];
        for v in ["one", "two", "two"] {
            keep(&at(v), &files).unwrap();
        }
        clean(&place, &[at("two").to_string_lossy().into_owned()]).unwrap();
        assert!(!at("one").exists() && !at("two.new").exists());
        assert_eq!(fs::read_to_string(at("two").join("a/x.conf")).unwrap(), "SecMarker A\n");
        clean(&place, &[]).unwrap();
        assert!(fs::read_dir(&place).unwrap().next().is_none());
    }
}
