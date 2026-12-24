//! ModSecurity in Apache: its settings, its rules and its log.
//!
//! Everything that the panel decides is in one generated file. Changes to rules
//! wait in the state file until somebody deploys them, as documented.

pub(crate) mod providers;

use crate::settings::{Key, KeyKind};
use crate::system::run as run_program;
use crate::{Caller, Inner, domains, internal, reject, system};
use panelkeel_places::here;
use panelkeel_proto::Failure;
use panelkeel_proto::security::{Reply, WafDomain, WafFile, WafHit, WafOp, WafRule};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// Written by the setup.
pub(super) const BASE: &str = "/etc/panelkeel-waf/base.conf";
/// Written by the broker.
pub(super) const PANEL: &str = "/etc/panelkeel-waf/panel.conf";
fn log_file() -> PathBuf {
    Path::new(here().apache_logs).join("modsec_audit.log")
}

/// The administrator's own rules, with the name that the documentation uses.
const OWN: &str = "modsec2.user.conf";
const VENDOR: &str = "OWASP";
const VENDOR_FOLDER: &str = "modsec_vendor_configs/OWASP/";
const MOST_TEXT: usize = 256 * 1024;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    settings: BTreeMap<u8, String>,
    /// Files that are not in use.
    inactive: BTreeSet<String>,
    vendor_off: bool,
    /// Sets of rules that came from other providers.
    providers: BTreeMap<String, providers::Kept>,
    used: BTreeMap<String, Rules>,
    waiting: BTreeMap<String, Rules>,
    /// Websites without the firewall, by account.
    pub(super) off: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Rules {
    /// Only for the administrator's own file.
    text: String,
    disabled: BTreeSet<u64>,
}

impl State {
    pub(super) fn is_off(&self, user: &str, website: &str) -> bool {
        self.off.get(user).is_some_and(|o| o.contains(website))
    }

    pub(super) fn has_rules(&self) -> bool {
        let providers = self.providers.values().any(|p| p.on);
        self.settings.get(&2).is_none_or(|v| v.is_empty() || v == "On") && (!self.vendor_off || providers)
    }

    pub(super) fn forget(&mut self, user: &str) {
        self.off.remove(user);
    }

    /// The newest version, in use or not.
    fn newest(&self, file: &str) -> Rules {
        self.waiting.get(file).or_else(|| self.used.get(file)).cloned().unwrap_or_default()
    }
}

/// Number, directive and what it accepts.
enum Kind {
    One(&'static [&'static str]),
    File,
    Key,
    Number,
}

const ENGINE: Kind = Kind::One(&["On", "Off", "DetectionOnly"]);
/// 6 is SecGuardianLog, which gives the log to a program.
const OPTIONS: &[(u8, &str, Kind)] = &[
    (0, "SecAuditEngine", Kind::One(&["On", "Off", "RelevantOnly"])),
    (1, "SecConnEngine", ENGINE),
    (2, "SecRuleEngine", ENGINE),
    (3, "SecDisableBackendCompression", Kind::One(&["On", "Off"])),
    (4, "SecGeoLookupDb", Kind::File),
    (5, "SecGsbLookupDb", Kind::File),
    (7, "SecHttpBlKey", Kind::Key),
    (8, "SecPcreMatchLimit", Kind::Number),
    (9, "SecPcreMatchLimitRecursion", Kind::Number),
];

fn check_setting(id: u8, value: &str) -> Result<(), Failure> {
    if id == 6 {
        return reject("A program that reads the log would run with all rights, so this setting is not supported.");
    }
    let Some((_, name, kind)) = OPTIONS.iter().find(|(n, ..)| *n == id) else {
        return reject("There is no setting with this number.");
    };
    let good = value.is_empty()
        || match kind {
            Kind::One(all) => all.contains(&value),
            Kind::File => {
                value.starts_with('/')
                    && !value.contains("..")
                    && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
            }
            Kind::Key => value.len() == 12 && value.bytes().all(|b| b.is_ascii_lowercase()),
            Kind::Number => value.parse::<u32>().is_ok_and(|n| (1000..=10_000_000).contains(&n)),
        };
    if good {
        return Ok(());
    }
    let wanted = match kind {
        Kind::One(all) => format!("one of {}", all.join(", ")),
        Kind::File => "the full path of a file".into(),
        Kind::Key => "a key of 12 small letters".into(),
        Kind::Number => "a number from 1000 to 10000000".into(),
    };
    reject(format!("{name} must be {wanted}."))
}

// ---- rules ----

#[derive(Debug, PartialEq, Clone, Copy)]
enum What {
    Rule,
    Comment,
    Other,
}

struct Piece {
    text: String,
    what: What,
    id: Option<u64>,
    message: String,
}

fn pattern(text: &str) -> Regex {
    // Only for fixed texts, which the tests cover.
    Regex::new(text).unwrap_or_else(|_| unreachable!())
}

static ID: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?i)(^|[,\s])id\s*:\s*'?(\d{1,18})'?"));
static MESSAGE: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?i)(?:^|[,\s])msg\s*:\s*'((?:[^'\\]|\\.)*)'"));
/// ModSecurity accepts spaces between an action and its value.
static PROGRAMS: LazyLock<Regex> = LazyLock::new(|| pattern(r"exec\s*:|@inspectfile|@fuzzyhash"));
static CHAIN: LazyLock<Regex> = LazyLock::new(|| pattern(r"(?i)(^|[,\s])chain([,\s]|$)"));

/// The last quoted text of a directive, which holds its actions, and where it is.
fn actions(directive: &str) -> std::ops::Range<usize> {
    let text = directive.trim_end();
    let Some(inside) = text.strip_suffix('"') else {
        return text.rfind(char::is_whitespace).map_or(0, |n| n + 1)..text.len();
    };
    let quoted = |at: usize| inside[..at].bytes().rev().take_while(|b| *b == b'\\').count() % 2 == 1;
    let start = inside.match_indices('"').rev().map(|(n, _)| n).find(|n| !quoted(*n));
    start.map_or(0, |n| n + 1)..inside.len()
}

/// Splits a file into its rules, comments and other directives.
fn pieces(text: &str) -> Vec<Piece> {
    let mut out: Vec<Piece> = Vec::new();
    let (mut held, mut lines) = (String::new(), text.lines().peekable());
    let mut chained = false;
    let comment = |held: &mut String, out: &mut Vec<Piece>| {
        if !held.is_empty() {
            out.push(Piece { text: std::mem::take(held), what: What::Comment, id: None, message: String::new() });
        }
    };
    while let Some(line) = lines.next() {
        if line.trim().is_empty() {
            comment(&mut held, &mut out);
            continue;
        }
        if line.trim_start().starts_with('#') {
            held += line;
            held.push('\n');
            continue;
        }
        let mut directive = line.to_owned();
        while directive.ends_with('\\')
            && let Some(next) = lines.next()
        {
            directive.push('\n');
            directive += next;
        }
        let name = directive.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();
        let what = if matches!(name.as_str(), "secrule" | "secaction") { What::Rule } else { What::Other };
        // Without the line ends, which can be anywhere between two actions.
        let own = directive[actions(&directive)].replace("\\\n", "");
        let goes_on = what == What::Rule && CHAIN.is_match(&own);
        match out.last_mut() {
            Some(first) if chained && what == What::Rule => {
                first.text += &format!("{held}{directive}\n");
                held.clear();
            }
            _ => {
                let id = ID.captures(&own).filter(|_| what == What::Rule).and_then(|c| c[2].parse().ok());
                let message = MESSAGE.captures(&own).map(|c| c[1].replace("\\'", "'")).unwrap_or_default();
                out.push(Piece { text: format!("{}{directive}\n", std::mem::take(&mut held)), what, id, message });
            }
        }
        chained = goes_on;
    }
    comment(&mut held, &mut out);
    out
}

/// The administrator's own rules can only be rules. Other directives could
/// include files, run programs or end the section that the file is in.
fn check_text(text: &str) -> Result<(), Failure> {
    if text.len() > MOST_TEXT {
        return reject("The rules are too long.");
    }
    if text.contains(|c: char| c.is_control() && !"\n\t".contains(c)) {
        return reject("Rules cannot contain control characters.");
    }
    let mut seen = BTreeSet::new();
    for piece in pieces(text) {
        if piece.text.trim_end().ends_with('\\') {
            return reject("The last line of a rule cannot end with a backslash.");
        }
        let directives = piece.text.lines().filter(|l| !l.trim_start().starts_with('#')).collect::<Vec<_>>().join("\n");
        let first = directives.split_whitespace().next().unwrap_or_default().to_ascii_lowercase();
        if piece.what == What::Other && first != "secmarker" {
            return reject("Only SecRule, SecAction and SecMarker can be used here.");
        }
        let plain = directives.replace("\\\n", "").to_ascii_lowercase();
        // These start programs with the web server's rights, or before it gives up root's.
        if let Some(bad) = PROGRAMS.find(&plain) {
            return reject(format!("“{}” runs programs, so it cannot be used here.", bad.as_str().escape_debug()));
        }
        if piece.what == What::Rule {
            match piece.id {
                None => return reject("Every rule needs an “id”."),
                Some(id) if !seen.insert(id) => return reject(format!("Two rules have the id {id}.")),
                Some(_) => {}
            }
        }
    }
    Ok(())
}

fn one_rule(text: &str) -> Result<Piece, Failure> {
    check_text(text)?;
    let mut rules = pieces(text);
    match (rules.pop(), rules.is_empty()) {
        (Some(rule), true) if rule.what == What::Rule => Ok(rule),
        _ => reject("This must be exactly one rule."),
    }
}

fn vendor_name(file: &str) -> Option<&str> {
    file.strip_prefix(VENDOR_FOLDER)
}

impl<S: system::System> Inner<S> {
    fn waf_ready(&self) -> Result<(), Failure> {
        if self.system.waf_ready() { Ok(()) } else { reject("ModSecurity is not installed on this server.") }
    }

    fn waf_files(&self) -> Result<Vec<WafFile>, Failure> {
        let s = &self.store.state.security.waf;
        let own = WafFile {
            file: OWN.into(),
            vendor: String::new(),
            active: !s.inactive.contains(OWN),
            waiting: s.waiting.contains_key(OWN),
            vendor_active: true,
        };
        let names = self.system.waf_files().map_err(internal("list the rules"))?;
        let vendor = names.into_iter().map(|name| {
            let file = format!("{VENDOR_FOLDER}{name}");
            WafFile {
                active: !s.inactive.contains(&file),
                waiting: s.waiting.contains_key(&file),
                vendor: VENDOR.into(),
                vendor_active: !s.vendor_off,
                file,
            }
        });
        let others = s.providers.iter().flat_map(|(id, kept)| {
            kept.names(id).map(|file| WafFile {
                active: !s.inactive.contains(&file),
                waiting: s.waiting.contains_key(&file),
                vendor: id.clone(),
                vendor_active: kept.on,
                file,
            })
        });
        Ok(std::iter::once(own).chain(vendor).chain(others).collect())
    }

    /// Only names that [`Self::waf_files`] lists ever become a path.
    fn waf_known(&self, files: &[String]) -> Result<(), Failure> {
        let known = self.waf_files()?;
        match files.iter().find(|f| !known.iter().any(|k| k.file == **f)) {
            Some(f) => reject(format!("There is no file of rules named “{}”.", f.escape_debug())),
            None => Ok(()),
        }
    }

    fn waf_text(&self, file: &str) -> Result<String, Failure> {
        let s = &self.store.state.security.waf;
        let name = match (vendor_name(file), s.provider_path(file)) {
            (Some(name), _) => format!("{}/{name}", here().waf_rules),
            (None, Some(path)) => path,
            (None, None) => return Ok(s.newest(file).text),
        };
        self.system.waf_file(&name).map_err(internal("read the rules"))
    }

    fn waf_config(&self, s: &State) -> Result<String, Failure> {
        let mut text = "# Written by the panel. Changes here are overwritten.\n".to_owned();
        for (id, name, _) in OPTIONS {
            if let Some(value) = s.settings.get(id) {
                text += &format!("{name} {value}\n");
            }
        }
        let names = if s.vendor_off { vec![] } else { self.system.waf_files().map_err(internal("list the rules"))? };
        if !names.is_empty() {
            text += &format!("Include {}\n", here().waf_setup);
            // The set's own exceptions for the pages where authors write HTML. Version 4 has none.
            text += "SecAction \"id:900130,phase:1,nolog,pass,t:none,setvar:tx.crs_exclusions_wordpress=1\"\n";
        }
        let own = s.used.get(OWN);
        if let Some(rules) = own.filter(|_| !s.inactive.contains(OWN)) {
            text += &format!("{}\n", rules.text.trim_end());
        }
        for name in names.iter().filter(|n| !s.inactive.contains(&format!("{VENDOR_FOLDER}{n}"))) {
            text += &format!("Include {}/{name}\n", here().waf_rules);
        }
        for (id, kept) in s.providers.iter().filter(|(_, kept)| kept.on) {
            for file in kept.names(id).filter(|f| !s.inactive.contains(f)) {
                text += &format!("Include {}\n", s.provider_path(&file).unwrap_or_default());
            }
        }
        for id in s.used.values().flat_map(|r| &r.disabled) {
            text += &format!("SecRuleRemoveById {id}\n");
        }
        Ok(text)
    }

    /// Changes the state only if Apache accepts the result.
    fn waf_change(&mut self, change: impl FnOnce(&mut State)) -> Result<(), Failure> {
        let mut next = self.store.state.security.waf.clone();
        change(&mut next);
        let text = self.waf_config(&next)?;
        if let Err(e) = self.system.waf_apply(&text) {
            panelkeel_log::error!("the web application firewall was not changed: {e}");
            return reject(format!("Apache does not accept this, so nothing was changed: {}", said(&e.to_string())));
        }
        let before = self.store.state.security.waf.clone();
        if let Err(e) = self.save(|s| s.security.waf = next) {
            let old = self.waf_config(&before)?;
            self.system.waf_apply(&old).map_err(internal("undo the change"))?;
            return Err(e);
        }
        Ok(())
    }

    fn waf_wait(&mut self, file: &str, rules: Rules) -> Result<(), Failure> {
        let file = file.to_owned();
        self.save(|s| {
            let s = &mut s.security.waf;
            if s.used.get(&file).cloned().unwrap_or_default() == rules {
                s.waiting.remove(&file);
            } else {
                s.waiting.insert(file, rules);
            }
        })
        .map(|_| ())
    }

    /// Lets a new version of the administrator's own file wait.
    fn waf_own(&mut self, text: String, disabled: BTreeSet<u64>) -> Result<(), Failure> {
        check_text(&text)?;
        if let Some(why) = self.system.waf_check(&text).map_err(internal("check the rules"))? {
            return reject(format!("Apache does not accept this: {}", said(&why)));
        }
        let ids: BTreeSet<u64> = pieces(&text).iter().filter_map(|p| p.id).collect();
        let disabled = disabled.intersection(&ids).copied().collect();
        self.waf_wait(OWN, Rules { text, disabled })
    }
}

/// The part of Apache's answer that says what is wrong.
fn said(why: &str) -> String {
    let useful = |l: &&str| !l.trim().is_empty() && !l.starts_with("AH0") && !l.contains("Syntax error on line");
    let line = why.lines().rfind(useful).or_else(|| why.lines().next()).unwrap_or_default();
    line.trim().chars().take(300).collect()
}

/// At the start, because an update of the set of rules can bring other files.
pub(crate) fn refresh<S: system::System>(inner: &mut Inner<S>) {
    if inner.system.waf_ready()
        && let Err(e) = inner.waf_change(|_| ())
    {
        panelkeel_log::error!("the web application firewall is not up to date: {e:?}");
    }
}

fn own_only(file: &str) -> Result<(), Failure> {
    if file == OWN {
        return Ok(());
    }
    reject(format!("Only the rules in {OWN} can be changed. Rules of others can be turned off."))
}

fn describe(file: &str, piece: Piece, s: &State) -> WafRule {
    let waiting = s.waiting.get(file);
    let (new, old) = (s.newest(file), s.used.get(file).cloned().unwrap_or_default());
    let disabled = piece.id.is_some_and(|id| new.disabled.contains(&id));
    let changed = piece.id.is_some_and(|id| old.disabled.contains(&id)) != disabled
        || file == OWN && !old.text.contains(piece.text.trim_end());
    WafRule {
        file: file.into(),
        id: piece.id,
        message: piece.message,
        text: piece.text,
        disabled,
        waiting: waiting.is_some() && changed,
        other: piece.what != What::Rule,
    }
}

pub(super) fn run<S: system::System>(inner: &mut Inner<S>, caller: &Caller, op: WafOp) -> Result<Reply, Failure> {
    match &op {
        // Any visitor can find this out.
        WafOp::Installed => return Ok(Reply::On(inner.system.waf_ready())),
        WafOp::Domains { user } | WafOp::SetDomains { user, .. } => {
            caller.may_use(user)?;
            inner.account(user)?;
        }
        _ => caller.need("all")?,
    }
    inner.waf_ready()?;
    match op {
        WafOp::Installed => Ok(Reply::On(true)),
        WafOp::Settings => Ok(Reply::Settings(inner.store.state.security.waf.settings.clone())),
        WafOp::Set(values) => {
            values.iter().try_for_each(|(id, value)| check_setting(*id, value))?;
            inner.waf_change(|s| {
                for (id, value) in values {
                    if value.is_empty() {
                        s.settings.remove(&id)
                    } else {
                        s.settings.insert(id, value)
                    };
                }
            })?;
            Ok(Reply::Done)
        }
        WafOp::Files => inner.waf_files().map(Reply::Files),
        WafOp::Rules { files } => {
            inner.waf_known(&files)?;
            let mut all = Vec::new();
            for file in &files {
                let text = inner.waf_text(file)?;
                all.extend(pieces(&text).into_iter().map(|p| describe(file, p, &inner.store.state.security.waf)));
            }
            Ok(Reply::Rules(all))
        }
        WafOp::Activate { files, on } => {
            inner.waf_known(&files)?;
            inner.waf_change(|s| {
                for file in files {
                    if on {
                        s.inactive.remove(&file)
                    } else {
                        s.inactive.insert(file)
                    };
                }
            })?;
            Ok(Reply::Done)
        }
        WafOp::ActivateVendor { vendor, on } => {
            if vendor != VENDOR && !inner.store.state.security.waf.providers.contains_key(&vendor) {
                return reject("There is no set of rules with this name.");
            }
            inner.waf_change(|s| match s.providers.get_mut(&vendor) {
                Some(kept) => kept.on = on,
                None => s.vendor_off = !on,
            })?;
            Ok(Reply::Done)
        }
        WafOp::Check(rule) => {
            let problem = match one_rule(&rule) {
                Err(Failure::Rejected(why)) => Some(why),
                Err(e) => return Err(e),
                Ok(_) => inner.system.waf_check(&rule).map_err(internal("check the rule"))?.map(|w| said(&w)),
            };
            Ok(Reply::Problem(problem))
        }
        WafOp::Text(file) => {
            inner.waf_known(std::slice::from_ref(&file))?;
            inner.waf_text(&file).map(Reply::Text)
        }
        WafOp::AddRule { file, rule } => {
            own_only(&file)?;
            let new = one_rule(&rule)?;
            let old = inner.store.state.security.waf.newest(OWN);
            if new.id.is_some_and(|id| pieces(&old.text).iter().any(|p| p.id == Some(id))) {
                return reject("There is already a rule with this id.");
            }
            let id = new.id;
            inner.waf_own(format!("{}{}\n", ended(&old.text), rule.trim_end()), old.disabled)?;
            Ok(Reply::Rules(own_rule(inner, id)))
        }
        WafOp::EditRule { file, id, rule } => {
            own_only(&file)?;
            let new = rule.as_deref().map(one_rule).transpose()?;
            let old = inner.store.state.security.waf.newest(OWN);
            let mut found = false;
            let mut text = String::new();
            for piece in pieces(&old.text) {
                if piece.id == Some(id) {
                    found = true;
                    if let Some(rule) = &rule {
                        text += &format!("{}\n", rule.trim_end());
                    }
                } else {
                    text += &piece.text;
                }
                text += "\n";
            }
            if !found {
                return reject("There is no rule with this id.");
            }
            inner.waf_own(text, old.disabled)?;
            Ok(Reply::Rules(own_rule(inner, new.and_then(|n| n.id))))
        }
        WafOp::CloneRule { file, id } => {
            inner.waf_known(std::slice::from_ref(&file))?;
            let from = pieces(&inner.waf_text(&file)?);
            let Some(rule) = from.iter().find(|p| p.id == Some(id)) else {
                return reject("There is no rule with this id.");
            };
            let old = inner.store.state.security.waf.newest(OWN);
            let used: BTreeSet<u64> = pieces(&old.text).iter().filter_map(|p| p.id).collect();
            // Up to 99999, ids are for local use.
            let Some(new) = (1..=99_999).find(|n| !used.contains(n)) else { return reject("No id is free.") };
            let old_id = pattern(&format!(r#"(?i)([",\s])id\s*:\s*'?{id}'?"#));
            let text = old_id.replace(&rule.text, |c: &regex::Captures| format!("{}id:{new}", &c[1])).into_owned();
            inner.waf_own(format!("{}{text}", ended(&old.text)), old.disabled)?;
            Ok(Reply::Rules(own_rule(inner, Some(new))))
        }
        WafOp::SwitchRule { file, id, on } => {
            inner.waf_known(std::slice::from_ref(&file))?;
            if !pieces(&inner.waf_text(&file)?).iter().any(|p| p.id == Some(id)) {
                return reject("There is no rule with this id.");
            }
            let mut rules = inner.store.state.security.waf.newest(&file);
            if on {
                rules.disabled.remove(&id)
            } else {
                rules.disabled.insert(id)
            };
            inner.waf_wait(&file, rules)?;
            Ok(Reply::Done)
        }
        WafOp::SetText { file, text, first, last } => {
            own_only(&file)?;
            let old = inner.store.state.security.waf.newest(OWN);
            let text = if first { text } else { old.text + &text };
            if last {
                inner.waf_own(text, old.disabled)?;
            } else if text.len() > MOST_TEXT {
                return reject("The rules are too long.");
            } else {
                // Checked with the last part, and again before it is used.
                inner.waf_wait(OWN, Rules { text, disabled: old.disabled })?;
            }
            Ok(Reply::Done)
        }
        WafOp::Deploy(file) => {
            inner.waf_known(std::slice::from_ref(&file))?;
            let Some(rules) = inner.store.state.security.waf.waiting.get(&file).cloned() else {
                return reject("No changes of this file are waiting.");
            };
            check_text(&rules.text)?;
            inner.waf_change(|s| {
                s.waiting.remove(&file);
                s.used.insert(file, rules);
            })?;
            Ok(Reply::Done)
        }
        WafOp::Discard(file) => {
            inner.waf_known(std::slice::from_ref(&file))?;
            inner.save(|s| _ = s.security.waf.waiting.remove(&file))?;
            Ok(Reply::Done)
        }
        WafOp::Log => Ok(Reply::Log(inner.waf_hits()?)),
        WafOp::Domains { user } => Ok(Reply::Domains(websites(inner, &user))),
        WafOp::SetDomains { user, domains, on } => {
            let all: Vec<String> = websites(inner, &user).into_iter().map(|w| w.domain).collect();
            let wanted = domains.unwrap_or_else(|| all.clone());
            if let Some(unknown) = wanted.iter().find(|d| !all.contains(d)) {
                return reject(format!("“{}” is not a website of this account.", unknown.escape_debug()));
            }
            let before = inner.store.state.security.waf.off.get(&user).cloned().unwrap_or_default();
            let mut after: BTreeSet<String> = before.iter().filter(|d| all.contains(d)).cloned().collect();
            for domain in wanted {
                if on {
                    after.remove(&domain)
                } else {
                    after.insert(domain)
                };
            }
            let set = |inner: &mut Inner<S>, off: BTreeSet<String>| {
                let user = user.clone();
                inner.save(|s| _ = s.security.waf.off.insert(user, off))
            };
            set(inner, after)?;
            if let Err(e) = super::publish(inner, &user) {
                set(inner, before)?;
                return Err(e);
            }
            Ok(Reply::Domains(websites(inner, &user)))
        }
    }
}

fn ended(text: &str) -> String {
    let text = text.trim_end();
    if text.is_empty() { String::new() } else { format!("{text}\n\n") }
}

fn own_rule<S>(inner: &Inner<S>, id: Option<u64>) -> Vec<WafRule> {
    let s = &inner.store.state.security.waf;
    let found = pieces(&s.newest(OWN).text).into_iter().filter(|p| id.is_some() && p.id == id);
    found.map(|p| describe(OWN, p, s)).collect()
}

fn websites<S: system::System>(inner: &Inner<S>, user: &str) -> Vec<WafDomain> {
    let s = &inner.store.state.security.waf;
    let all = domains::websites(inner, user).into_iter().enumerate();
    all.map(|(n, w)| WafDomain {
        main: n == 0,
        aliases: w.names().into_iter().filter(|a| *a != w.name).collect(),
        on: !s.is_off(user, &w.name),
        domain: w.name,
    })
    .collect()
}

// ---- the real system ----

pub(super) fn files() -> io::Result<Vec<String>> {
    let mut all: Vec<String> =
        fs::read_dir(here().waf_rules)?.flatten().filter_map(|e| e.file_name().into_string().ok()).collect();
    // 903.9005 holds exceptions for the pages of another panel, which are not on this server.
    all.retain(|n| n.ends_with(".conf") && !n.contains("-903.9005-"));
    all.sort();
    Ok(all)
}

/// Apache's own test of these rules alone, away from the running server.
pub(super) fn check(text: &str) -> io::Result<Option<String>> {
    let dir = Path::new("/run/panelkeel/waf-check");
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir)?;
    let modules = here().apache_modules;
    let config = format!(
        "ServerRoot {0}\nServerName check\nPidFile {0}/pid\nErrorLog {0}/log\n\
         LoadModule mpm_event_module {modules}/mod_mpm_event.so\nLoadModule unique_id_module {modules}/mod_unique_id.so\n\
         LoadModule security2_module {modules}/mod_security2.so\n{text}\n",
        dir.display()
    );
    let file = dir.join("check.conf");
    let result = fs::write(&file, config).and_then(|()| {
        run_program(here().apache_program, ["-t", "-f", &file.to_string_lossy()], None).map_err(io::Error::other)
    });
    let _ = fs::remove_dir_all(dir);
    match result {
        Ok(()) => Ok(None),
        Err(e) if e.to_string().contains("failed (") => Ok(Some(e.to_string())),
        Err(e) => Err(e),
    }
}

/// The last megabyte is enough for a few hundred entries.
pub(super) fn log() -> io::Result<String> {
    let mut file = match fs::File::open(log_file()) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        file => file?,
    };
    let length = file.metadata()?.len();
    file.seek(SeekFrom::Start(length.saturating_sub(1 << 20)))?;
    let mut bytes = Vec::new();
    file.take(1 << 20).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

static VALUE: LazyLock<Regex> = LazyLock::new(|| pattern(r#"\[(\w+) "((?:[^"\\]|\\.)*)"\]"#));
static CODE: LazyLock<Regex> = LazyLock::new(|| pattern(r"with code (\d{3})"));

/// Documented: 0 keeps them for ever. Here they still go with the web server's log, which is rotated.
const KEEP_HITS: Key = Key::main("modsec_keep_hits", KeyKind::Number(0, 3650), "7", "firewall");
pub const SETTINGS: &[Key] = &[KEEP_HITS];

impl<S: system::System> Inner<S> {
    /// What the log holds, without what is too old.
    fn waf_hits(&self) -> Result<Vec<WafHit>, Failure> {
        let mut all = hits(&self.system.waf_log().map_err(internal("read the log"))?);
        let days = self.store.state.settings.number(&KEEP_HITS);
        if days > 0 {
            let first = chrono::Local::now().naive_local() - chrono::Duration::days(days as i64);
            // The same form as the entries', which sorts by time.
            let first = first.format("%Y-%m-%d %H:%M:%S").to_string();
            all.retain(|h| h.at >= first);
        }
        Ok(all)
    }
}

/// One entry for each rule that a request met, the newest first.
fn hits(log: &str) -> Vec<WafHit> {
    let mut all = Vec::new();
    let (mut section, mut first) = (' ', false);
    let mut request = WafHit::default();
    let mut found: Vec<WafHit> = Vec::new();
    for line in log.lines() {
        // Each part begins like --1a2b3c4d-B-- .
        let mark = line.strip_prefix("--").and_then(|l| l.strip_suffix("--")).and_then(|l| l.split_once('-'));
        if let Some((id, part)) = mark
            && part.len() == 1
            && id.bytes().all(|b| b.is_ascii_hexdigit())
        {
            section = part.chars().next().unwrap_or(' ');
            first = true;
            match section {
                'A' => (request, found) = (WafHit::default(), Vec::new()),
                'Z' => {
                    for hit in found.drain(..) {
                        let WafHit { at, ip, host, method, path, version, offset_minutes, .. } = request.clone();
                        let status = if hit.status == 0 { request.status } else { hit.status };
                        all.push(WafHit { at, ip, host, method, path, version, offset_minutes, status, ..hit });
                    }
                }
                _ => {}
            }
            continue;
        }
        match section {
            'A' if first => {
                let (time, rest) = line.trim_start_matches('[').split_once("] ").unwrap_or_default();
                if let Ok(t) = chrono::DateTime::parse_from_str(time, "%d/%b/%Y:%H:%M:%S%.f %z") {
                    request.at = t.format("%Y-%m-%d %H:%M:%S").to_string();
                    request.offset_minutes = t.offset().local_minus_utc() / 60;
                }
                request.ip = rest.split(' ').nth(1).unwrap_or_default().into();
            }
            'B' if first => {
                let mut words = line.split(' ');
                let mut next = || words.next().unwrap_or_default().to_owned();
                // The rest of an address can hold what a visitor typed.
                (request.method, request.path, request.version) = (next(), next(), next());
                request.path = request.path.split('?').next().unwrap_or_default().into();
            }
            'B' => {
                if let Some((name, value)) = line.split_once(':')
                    && name.eq_ignore_ascii_case("host")
                {
                    request.host = value.trim().into();
                }
            }
            'F' if first => request.status = line.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0),
            'H' => {
                if let Some(text) = line.strip_prefix("Message: ") {
                    found.push(hit(text));
                }
            }
            _ => {}
        }
        first = false;
    }
    all.reverse();
    all.truncate(500);
    all
}

fn hit(text: &str) -> WafHit {
    let mut h = WafHit::default();
    for c in VALUE.captures_iter(text) {
        let value = c[2].replace("\\\"", "\"");
        match &c[1] {
            "file" => h.file = value,
            "line" => h.line = value.parse().unwrap_or(0),
            "id" => h.id = value.parse().unwrap_or(0),
            "msg" => h.message = value,
            "data" => h.data = value,
            "severity" => h.severity = value,
            _ => {}
        }
    }
    let said = text.split(" [file \"").next().unwrap_or(text);
    let (action, reason) = said.split_once("). ").map_or((said.to_owned(), ""), |(a, r)| (format!("{a})."), r));
    h.status = CODE.captures(&action).and_then(|c| c[1].parse().ok()).unwrap_or(0);
    let warning = said.strip_prefix("Warning. ");
    (h.action, h.reason) = match warning {
        Some(reason) => ("Warning".into(), reason.into()),
        None => (action, reason.into()),
    };
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_splits_into_rules() {
        let text = "# About the file\n\n# Two together\nSecRule ARGS \"@rx a\\\"b, chain\" \\\n    \"id:'7',\\\n    phase:2,deny,\\\n    msg:'It\\'s, bad',\\\n    chain\"\n  SecRule REQUEST_METHOD \"POST\"\nSecAction \"id:8,pass,nolog\"\nSecMarker END\n";
        let all = pieces(text);
        let shown: Vec<_> = all.iter().map(|p| (p.what, p.id, p.message.as_str())).collect();
        let none = String::new();
        assert_eq!(
            shown,
            [
                (What::Comment, None, none.as_str()),
                (What::Rule, Some(7), "It's, bad"),
                (What::Rule, Some(8), ""),
                (What::Other, None, "")
            ]
        );
        assert!(all[1].text.starts_with("# Two") && all[1].text.contains("POST"));
    }

    #[test]
    fn own_rules_are_only_rules() {
        let bad = |t: &str| check_text(t).is_err();
        assert!(!bad("SecRule ARGS \"@contains x\" \"id:1,deny\"\n# note\nSecMarker X"));
        for text in [
            "Include /etc/shadow",
            "</IfModule>",
            "SecRule ARGS x \"deny\"",
            "SecAction \"id:1,pass\"\nSecAction \"id:1,pass\"",
            "SecAction \"id:1,pass,exec:/tmp/x\"",
            "SecAction \"id:1,pass,ex\\\nec:/tmp/x\"",
            "SecAction \"id:1,pass,exec :/tmp/x\"",
            "SecRule FILES_TMPNAMES \"@inspectFile /tmp/x\" \"id:1\"",
            "SecRuleScript /tmp/x.lua",
            "SecAction \"id:1,pass\"\\",
            "SecAction \"id:1,pass\"\r",
        ] {
            assert!(bad(text), "{text}");
        }
    }

    #[test]
    fn the_log_gives_one_entry_for_each_rule() {
        let all = hits(include_str!("../../tests/waf.log"));
        assert_eq!(all.len(), 4);
        let h = &all[3];
        assert_eq!((h.host.as_str(), h.method.as_str(), h.path.as_str(), h.status), ("shop.example", "GET", "/", 403));
        assert_eq!((h.id, h.severity.as_str(), h.ip.as_str()), (942100, "CRITICAL", "192.0.2.7"));
        assert!(h.reason.starts_with("detected SQLi"), "{}", h.reason);
        assert_eq!(h.at, "2026-12-23 17:11:11");
    }
}
