//! Server functions (API 1) for the server's programs: packages, versions of
//! PHP, and updates. Those in [`OWN`] are ours: nothing is documented for them.
//!
//! The documented functions name packages as `ea-php83-php-gd`. The names of
//! the distribution work too.

use crate::{COMPATIBLE_WITH, Ctx, Handled, Handler, Stop, data, php, unexpected};
use panelkeel_proto::Reply as AnyReply;
use panelkeel_proto::software::{
    Change, Filter, Frequency, Job, Op, Package, Panel, Php, Plan, Profile, Reply, State, Tier, Work,
};
use panelkeel_software::{is_newer, names, packages};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("ea4_get_additional_pkg_prefixes", prefixes),
    ("ea4_get_currently_installed_packages", installed_names),
    ("ea4_list_profiles", profiles),
    ("ea4_metainfo", facts),
    ("ea4_recommendations", recommendations),
    ("ea4_save_profile", save_profile),
    ("get_update_availability", availability),
    ("installed_versions", versions),
    ("list_rpms", missing),
    ("package_manager_fixcache", repair_lists),
    ("package_manager_get_build_log", log),
    ("package_manager_get_package_info", package_info),
    ("package_manager_is_performing_actions", is_active),
    ("package_manager_list_packages", list),
    ("package_manager_resolve_actions", resolve),
    ("package_manager_submit_actions", submit),
    ("package_manager_upgrade", upgrade),
    ("set_cpanel_updates", set_frequency),
    ("start_cpanel_update", update_panel),
    ("update_updateconf", set_preferences),
];

/// Not documented anywhere else than in docs/parts/software.md.
pub const OWN: &[(&str, Handler)] = &[
    ("panelkeel_look_for_update", look),
    ("panelkeel_php", php_overview),
    ("panelkeel_plan_packages", plan),
    ("panelkeel_refresh_packages", refresh),
    ("panelkeel_search_packages", search),
    ("panelkeel_set_updates", set_updates),
    ("panelkeel_software_jobs", jobs),
    ("panelkeel_update_system", update_system),
    ("panelkeel_updates", updates),
];

/// The broker describes this many packages at once.
const AT_ONCE: usize = 500;
/// How long a function waits for a job that is usually short.
const SHORT: Duration = Duration::from_secs(60);
/// A look at the address for new versions counts this long, in seconds.
const FRESH: i64 = 6 * 3600;

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::Software(op))? {
        AnyReply::Software(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn packages_in(c: &Ctx, state: Filter) -> Result<Vec<String>, Stop> {
    match call(c, Op::Packages { state })? {
        Reply::Packages(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn describe(c: &Ctx, names: &[String]) -> Result<Vec<Package>, Stop> {
    let mut all = vec![];
    for some in names.chunks(AT_ONCE) {
        match call(c, Op::Describe { packages: some.to_vec() })? {
            Reply::Details(more) => all.extend(more),
            _ => return Err(unexpected()),
        }
    }
    Ok(all)
}

fn start(c: &Ctx, work: Work) -> Result<(u32, bool, String), Stop> {
    match call(c, Op::Start(work))? {
        Reply::Started { id, new, log } => Ok((id, new, log)),
        _ => Err(unexpected()),
    }
}

/// Waits for a job that nothing else can be answered without.
fn wait(c: &Ctx, id: u32, most: Duration) -> Result<Option<Job>, Stop> {
    let begin = Instant::now();
    loop {
        let Reply::Job(job) = call(c, Op::Job { id })? else { return Err(unexpected()) };
        if !job.is_active() {
            return Ok(Some(job));
        }
        if begin.elapsed() > most {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn whole<T: std::str::FromStr>(c: &Ctx, name: &str) -> Result<T, String> {
    c.params.required(name)?.parse().map_err(|_| format!("“{name}” must be a whole number."))
}

fn real(names: Vec<String>) -> Result<Vec<String>, String> {
    let all = names.iter().map(|n| names::from_documented(n)).collect::<Result<Vec<_>, _>>()?;
    let mut all = all.concat();
    all.sort();
    all.dedup();
    Ok(all)
}

/// A documented name for a whole version means more packages when it is installed than when it goes:
/// every part needs the common one.
fn existing(names: Vec<String>) -> Result<Vec<String>, String> {
    let whole = |n: String| match n.strip_prefix("ea-php") {
        Some(d) if d.len() == 2 && d.bytes().all(|b| b.is_ascii_digit()) => {
            names::php_name(&format!("{}.{}", &d[..1], &d[1..]), "common")
        }
        _ => n,
    };
    real(names.into_iter().map(whole).collect())
}

fn change(c: &Ctx, remove: &str) -> Result<Change, Stop> {
    let p = c.params;
    Ok(Change {
        install: real(p.list("install"))?,
        remove: existing(p.list(remove))?,
        upgrade: existing(p.list("upgrade"))?,
    })
}

/// The documented name where there is one.
fn shown(name: &str) -> String {
    names::documented(name).unwrap_or_else(|| name.to_owned())
}

fn shown_all(names: &[String]) -> Vec<String> {
    names.iter().map(|n| shown(n)).collect::<BTreeSet<_>>().into_iter().collect()
}

/// Without the number that sorts versions, and what the distribution added: `1:2.4.58-1ubuntu8` is 2.4.58.
fn upstream(version: &str) -> &str {
    let version = version.split_once(':').map_or(version, |(_, v)| v);
    let version = version.rsplit_once('-').map_or(version, |(v, _)| v);
    version.split(['+', '~']).next().unwrap_or(version)
}

// ---- packages ----

fn list(c: &Ctx) -> Handled {
    let state = match c.params.text("state") {
        None | Some("any") => Filter::Any,
        Some("installed") => Filter::Installed,
        Some("not_installed") => Filter::NotInstalled,
        Some("updatable") => Filter::Updatable,
        Some(_) => return Err("“state” must be any, installed, not_installed or updatable.".into()),
    };
    let row = |n: String| json!({ "package": n });
    data(json!({ "packages": packages_in(c, state)?.into_iter().map(row).collect::<Vec<_>>() }))
}

fn state(s: State) -> &'static str {
    match s {
        State::Installed => "installed",
        State::NotInstalled => "not_installed",
        State::Updatable => "updatable",
    }
}

fn info_row(name: &str, d: &Package) -> Value {
    let now = d.installed.as_ref().or(d.latest.as_ref()).cloned().unwrap_or_default();
    json!({
        "package": name, "state": state(d.state), "architecture": d.architecture,
        // The lists of packages do not say it.
        "license": "",
        "short_description": d.about, "long_description": d.description, "more_info_url": d.homepage,
        "pkg_dep": { "requires": d.requires, "conflicts": d.conflicts }, "pkg_group": d.section,
        "version": upstream(&now), "release": now.rsplit_once('-').map_or("", |(_, r)| r),
        "repo_name": d.source, "size": d.size,
        "version_installed": d.installed.as_deref().unwrap_or(""), "version_latest": d.latest.as_deref().unwrap_or(""),
    })
}

fn only_ours(c: &Ctx) -> Result<bool, Stop> {
    match c.params.list("ns").iter().find(|n| *n != "ea") {
        Some(other) => {
            Err(format!("There are no packages “{}”. Only “ea” is known here.", other.escape_debug()).into())
        }
        None => Ok(!c.params.list("ns").is_empty()),
    }
}

fn package_info(c: &Ctx) -> Handled {
    if c.params.flag("disable-excludes")? == Some(true) {
        return Err("Nothing is excluded here, so “disable-excludes” cannot be 1.".into());
    }
    let asked = c.params.list("package");
    let (wanted, ours) = match (only_ours(c)?, asked.is_empty()) {
        (true, true) => {
            let mut all = packages_in(c, Filter::Any)?;
            all.retain(|n| names::documented(n).is_some());
            (all, true)
        }
        (false, false) => (existing(asked.clone())?, false),
        _ => return Err("Give either “package” or “ns”.".into()),
    };
    let found = describe(c, &wanted)?;
    // Under the name that was asked for.
    let as_asked = |d: &Package| {
        let documented = shown(&d.name);
        if ours || asked.contains(&documented) { documented } else { d.name.clone() }
    };
    data(json!({ "packages": found.iter().map(|d| info_row(&as_asked(d), d)).collect::<Vec<_>>() }))
}

fn planned(c: &Ctx, change: Change) -> Result<Plan, Stop> {
    match call(c, Op::Plan(change))? {
        Reply::Plan(plan) => Ok(plan),
        _ => Err(unexpected()),
    }
}

/// Documented: the packages are all that should be there afterwards. That can only be meant for the
/// packages of a namespace, so without one nothing is removed (undocumented).
fn resolve(c: &Ctx) -> Handled {
    c.params.required("package").or_else(|e| if c.params.list("package").is_empty() { Err(e) } else { Ok("") })?;
    let wanted = real(c.params.list("package"))?;
    let mut remove = vec![];
    if only_ours(c)? {
        for v in php_versions(c)?.iter().filter(|v| v.installed) {
            let prefix = names::php_name(&v.version, "");
            if !v.fixed && !wanted.iter().any(|n| n.starts_with(&prefix)) {
                remove.push(format!("{prefix}common"));
                continue;
            }
            // What the panel itself needs stays, and is not named.
            let extra = v.extensions.iter().filter(|e| e.installed && !e.fixed && !wanted.contains(&e.package));
            remove.extend(extra.map(|e| e.package.clone()));
        }
    }
    let plan = planned(c, Change { install: wanted, remove, upgrade: vec![] })?;
    data(json!({
        "install": shown_all(&plan.install), "uninstall": shown_all(&plan.remove), "upgrade": shown_all(&plan.upgrade),
        "unaffected": shown_all(&plan.unaffected),
    }))
}

fn submit(c: &Ctx) -> Handled {
    let (id, ..) = start(c, Work::Change(change(c, "uninstall")?))?;
    data(json!({ "build": id }))
}

/// Undocumented which packages: all of the system, without the kernel, which counts only after a restart.
fn upgrade(c: &Ctx) -> Handled {
    let (id, ..) = start(c, Work::Upgrade { only_ours: false, kernel: false })?;
    data(json!({ "build": id }))
}

fn is_active(c: &Ctx) -> Handled {
    let Reply::Job(job) = call(c, Op::Job { id: whole(c, "build")? })? else { return Err(unexpected()) };
    data(json!({ "active": job.is_active() as u8 }))
}

/// Undocumented whether the position counts lines or bytes. Here it is bytes, and lines are always whole.
fn log(c: &Ctx) -> Handled {
    let op = Op::Log { id: whole(c, "build")?, offset: whole(c, "offset")? };
    let Reply::Log { lines, offset, active } = call(c, op)? else { return Err(unexpected()) };
    data(json!({ "content": lines, "offset": offset, "still_running": active as u8 }))
}

fn repair_lists(c: &Ctx) -> Handled {
    let (id, ..) = start(c, Work::Repair)?;
    match wait(c, id, SHORT)? {
        Some(Job { ok: Some(true), .. }) => data(json!({ "cache_seems_ok_now": 1 })),
        Some(job) => Err(job.message.into()),
        None => Err(format!("The repair is not finished yet. It goes on as job {id}.").into()),
    }
}

fn missing(c: &Ctx) -> Handled {
    if c.params.text("target").is_some() {
        return Err("Packages have no targets here, so “target” would have no effect.".into());
    }
    let Reply::Packages(all) = call(c, Op::Missing)? else { return Err(unexpected()) };
    data(json!({ "rpms": all }))
}

// ---- profiles ----

fn prefixes(c: &Ctx) -> Handled {
    panel(c)?;
    data(json!({ "additional_pkg_prefixes": [] }))
}

fn installed_names(c: &Ctx) -> Handled {
    let all: BTreeSet<String> =
        packages_in(c, Filter::Installed)?.iter().filter_map(|n| names::documented(n)).collect();
    data(json!({ "packages": all }))
}

fn default_package(c: &Ctx) -> Result<String, Stop> {
    let default = php_versions(c)?.into_iter().find(|p| p.default);
    Ok(default.map(|p| php::package(&p.version)).ok_or("PHP is not installed on this server.")?)
}

fn facts(c: &Ctx) -> Handled {
    data(json!({
        "additional_packages": [], "default_php_handler": "none", "default_php_package": default_package(c)?,
    }))
}

/// The advice that is documented is about combinations that this panel does not install.
fn recommendations(c: &Ctx) -> Handled {
    panel(c)?;
    data(json!({}))
}

fn profiles(c: &Ctx) -> Handled {
    let Reply::Profiles { all, .. } = call(c, Op::Profiles)? else { return Err(unexpected()) };
    let versions = php_versions(c)?;
    let installed: BTreeSet<String> = packages_in(c, Filter::Installed)?.into_iter().collect();
    let known: BTreeSet<String> = packages_in(c, Filter::Any)?.into_iter().collect();
    // Versions from the other source are not in the lists before that source is, and can still be installed.
    let exists = |n: &String| {
        known.contains(n)
            || names::php_part(n).is_some_and(|(v, _)| versions.iter().any(|p| p.version == v && p.new_source))
    };
    let unknown = |pkgs: &[String]| -> Vec<String> {
        let gone = |n: &&String| names::from_documented(n).map_or(true, |real| !real.iter().all(exists));
        pkgs.iter().filter(gone).cloned().collect()
    };
    let active = |pkgs: &[String]| {
        pkgs.iter().all(|n| names::from_documented(n).is_ok_and(|real| real.iter().all(|r| installed.contains(r))))
    };
    let own: Vec<&Php> = versions.iter().filter(|v| v.fixed).collect();
    let supported: Vec<&Php> = versions.iter().filter(|v| !is_outdated(v)).collect();
    let ready = |name: &str, desc: &str, versions: &[&Php]| {
        let mut pkgs = vec!["ea-apache24".to_owned()];
        pkgs.extend(versions.iter().map(|v| php::package(&v.version)));
        json!({
            "name": name, "desc": desc, "version": "1.0", "active": active(&pkgs) as u8, "tags": ["Apache 2.4", "PHP-FPM"],
            "validation_data": { "not_on_server": unknown(&pkgs) }, "pkgs": pkgs,
        })
    };
    let custom = |(path, p): (&String, &Profile)| {
        json!({
            "name": p.name, "desc": p.desc, "version": p.version, "tags": p.tags, "path": path,
            "validation_data": { "not_on_server": unknown(&p.pkgs) }, "pkgs": p.pkgs,
        })
    };
    let mut answer = json!({ "cpanel": [
        ready("Standard", "The web server and the PHP version of the system.", &own),
        ready("All supported PHP versions", "Every version that still gets security fixes.", &supported),
    ] });
    // Documented: only there if there are some.
    if !all.is_empty() {
        answer["custom"] = all.iter().map(custom).collect();
    }
    data(answer)
}

fn save_profile(c: &Ctx) -> Handled {
    let p = c.params;
    let pkgs = p.list("pkg");
    real(pkgs.clone())?;
    let text = |name: &str| p.text(name).unwrap_or_default().to_owned();
    let profile = Profile {
        name: p.required("name")?.into(),
        desc: text("desc"),
        // Documented default.
        version: p.text("version").unwrap_or("0").into(),
        pkgs,
        tags: p.list("tag"),
    };
    let overwrite = p.flag("overwrite")?.unwrap_or(false);
    let op = Op::SaveProfile { file: p.required("filename")?.into(), profile, overwrite };
    match call(c, op)? {
        Reply::Saved { already: true, .. } => Ok((
            "There is a profile with this file name already, so nothing was saved.".into(),
            Some(json!({ "already_exists": 1 })),
            None,
        )),
        Reply::Saved { path, .. } => data(json!({ "path": path })),
        _ => Err(unexpected()),
    }
}

// ---- PHP ----

fn php_versions(c: &Ctx) -> Result<Vec<Php>, Stop> {
    match call(c, Op::Php)? {
        Reply::Php(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn is_outdated(p: &Php) -> bool {
    php::outdated(&p.version, &chrono::Utc::now().date_naive().to_string())
}

fn php_overview(c: &Ctx) -> Handled {
    let extension = |e: &panelkeel_proto::software::Extension| {
        json!({
            "name": e.name, "package": e.package, "about": e.about, "installed": e.installed as u8, "fixed": e.fixed as u8,
        })
    };
    let row = |p: &Php| {
        json!({
            "version": p.version, "package": php::package(&p.version), "installed": p.installed as u8,
            "default": p.default as u8, "fixed": p.fixed as u8, "websites": p.websites, "outdated": is_outdated(p) as u8,
            "new_source": p.new_source as u8, "extensions": p.extensions.iter().map(extension).collect::<Vec<_>>(),
        })
    };
    data(json!({ "versions": php_versions(c)?.iter().map(row).collect::<Vec<_>>() }))
}

// ---- for the screens ----

fn plan(c: &Ctx) -> Handled {
    let plan = planned(c, change(c, "uninstall")?)?;
    data(json!({
        "install": plan.install, "uninstall": plan.remove, "upgrade": plan.upgrade, "unaffected": plan.unaffected,
        "notes": plan.notes,
    }))
}

fn search(c: &Ctx) -> Handled {
    let wanted = c.params.required("text")?.to_lowercase();
    if wanted.len() < 2 {
        return Err("Search for at least two characters.".into());
    }
    let state_only = c.params.flag("installed")?.unwrap_or(false);
    let mut all = packages_in(c, if state_only { Filter::Installed } else { Filter::Any })?;
    all.retain(|n| n.contains(&wanted));
    // The names that fit best come first.
    all.sort_by_key(|n| (*n != wanted, !n.starts_with(&wanted), n.len()));
    let count = all.len();
    all.truncate(50);
    let mut found: BTreeMap<String, Package> = describe(c, &all)?.into_iter().map(|d| (d.name.clone(), d)).collect();
    let row = |d: Package| {
        json!({
            "package": d.name, "about": d.about, "state": state(d.state),
            "version_installed": d.installed.unwrap_or_default(), "version_latest": d.latest.unwrap_or_default(),
        })
    };
    let rows: Vec<Value> = all.iter().filter_map(|n| found.remove(n)).map(row).collect();
    data(json!({ "count": count, "packages": rows }))
}

fn kind(work: &Work) -> &'static str {
    match work {
        Work::Change(_) => "change",
        Work::Upgrade { .. } => "upgrade",
        Work::Refresh => "refresh",
        Work::Repair => "repair",
        Work::Look { .. } => "look",
        Work::UpdatePanel { .. } => "update_panel",
        Work::RepairPanel => "repair_panel",
    }
}

fn jobs(c: &Ctx) -> Handled {
    let Reply::Jobs(all) = call(c, Op::Jobs)? else { return Err(unexpected()) };
    let row = |j: Job| {
        let about = if let Work::Change(c) = &j.work { c.clone() } else { Change::default() };
        json!({
            "id": j.id, "kind": kind(&j.work), "started": j.started, "ended": j.ended, "active": j.is_active() as u8,
            "ok": (j.ok == Some(true)) as u8, "message": j.message,
            "install": about.install, "uninstall": about.remove, "upgrade": about.upgrade,
        })
    };
    data(json!({ "jobs": all.into_iter().map(row).collect::<Vec<_>>() }))
}

// ---- updates ----

fn panel(c: &Ctx) -> Result<Panel, Stop> {
    match call(c, Op::Panel)? {
        Reply::Panel(p) => Ok(p),
        _ => Err(unexpected()),
    }
}

fn frequency(f: Frequency) -> &'static str {
    match f {
        Frequency::Daily => "daily",
        Frequency::Manual => "manual",
        Frequency::Never => "never",
    }
}

fn a_frequency(name: &str, text: &str) -> Result<Frequency, String> {
    match text {
        "daily" => Ok(Frequency::Daily),
        "manual" => Ok(Frequency::Manual),
        "never" => Ok(Frequency::Never),
        _ => Err(format!("“{name}” must be daily, manual or never.")),
    }
}

const TIERS: [(&str, Tier); 5] = [
    ("edge", Tier::Edge),
    ("current", Tier::Current),
    ("release", Tier::Release),
    ("stable", Tier::Stable),
    ("lts", Tier::Lts),
];

fn tier(t: Tier) -> &'static str {
    TIERS.iter().find(|(_, own)| *own == t).map_or("release", |(name, _)| name)
}

fn a_tier(name: &str, text: &str) -> Result<Tier, String> {
    let text = text.to_ascii_lowercase();
    TIERS.iter().find(|(n, _)| *n == text).map(|(_, t)| *t).ok_or_else(|| {
        format!("“{name}” must be edge, current, release, stable or lts. A single version cannot be chosen here.")
    })
}

fn newest(p: &Panel) -> &str {
    p.newest.as_deref().filter(|n| is_newer(n, &p.version)).unwrap_or(&p.version)
}

/// Looks first if the last look is old.
fn availability(c: &Ctx) -> Handled {
    let mut p = panel(c)?;
    let mut reason = "OK".to_owned();
    if !p.can_update {
        reason =
            "This build of the panel does not know an address for new versions, so it cannot look for them.".into();
    } else if p.looked.is_none_or(|at| chrono::Utc::now().timestamp() - at > FRESH) {
        let (id, ..) = start(c, Work::Look { tier: p.tier })?;
        match wait(c, id, SHORT)? {
            Some(Job { ok: Some(true), .. }) => p = panel(c)?,
            Some(job) => return Err(job.message.into()),
            None => return Err("The address for new versions does not answer.".into()),
        }
    }
    let newest = newest(&p).to_owned();
    let available = newest != p.version;
    let answer = json!({
        "current_version": p.version, "newest_version": newest, "tier": tier(p.tier), "update_available": available as u8,
    });
    Ok((reason, Some(answer), None))
}

fn look(c: &Ctx) -> Handled {
    let tier = panel(c)?.tier;
    let (id, ..) = start(c, Work::Look { tier })?;
    data(json!({ "job": id }))
}

/// Documented: `sync` puts the files of the installed version back, and `force` installs again even if
/// there is nothing new.
fn update_panel(c: &Ctx) -> Handled {
    let p = panel(c)?;
    let work = match c.params.text("mode") {
        None | Some("null") => Work::UpdatePanel { tier: p.tier },
        Some("force") if newest(&p) != p.version => Work::UpdatePanel { tier: p.tier },
        Some("force" | "sync") => Work::RepairPanel,
        Some(_) => return Err("“mode” must be force or sync, or missing.".into()),
    };
    let (id, new, log) = start(c, work)?;
    // Our number of the work. The number of a process would mean nothing after a restart of the panel.
    data(json!({ "is_new": new as u8, "log_path": log, "pid": id }))
}

fn prefer(c: &Ctx, panel: Option<Frequency>, system: Option<Frequency>, tier: Option<Tier>) -> Result<(), Stop> {
    call(c, Op::SetPreferences { panel, system, tier }).map(|_| ())
}

fn set_frequency(c: &Ctx) -> Handled {
    let chosen = a_frequency("updates", c.params.required("updates")?)?;
    prefer(c, Some(chosen), None, None)?;
    data(json!({ "updates": frequency(chosen) }))
}

fn set_preferences(c: &Ctx) -> Handled {
    let p = c.params;
    for (name, why) in [
        ("SARULESUP", "the system's own timer updates the rules of the spam filter"),
        ("SECURITY_UPDATES", "every update of the panel can hold security fixes, so “UPDATES” decides about them too"),
        ("STAGING_DIR", "the panel chooses the folder for downloads itself"),
    ] {
        if p.text(name).is_some() {
            return Err(format!("“{name}” is not supported: {why}. Nothing was changed.").into());
        }
    }
    let frequency = |name: &str| p.text(name).map(|t| a_frequency(name, t)).transpose();
    let (panel, system) = (frequency("UPDATES")?, frequency("RPMUP")?);
    let tier = p.text("CPANEL").map(|t| a_tier("CPANEL", t)).transpose()?;
    if panel.is_none() && system.is_none() && tier.is_none() {
        return Err("Give at least one of “CPANEL”, “RPMUP” and “UPDATES”.".into());
    }
    prefer(c, panel, system, tier)?;
    Ok(("OK".into(), None, None))
}

fn set_updates(c: &Ctx) -> Handled {
    let p = c.params;
    let frequency = |name: &str| p.text(name).map(|t| a_frequency(name, t)).transpose();
    let tier = p.text("tier").map(|t| a_tier("tier", t)).transpose()?;
    prefer(c, frequency("panel")?, frequency("system")?, tier)?;
    Ok(("OK".into(), None, None))
}

fn update_system(c: &Ctx) -> Handled {
    let flag = |name: &str| c.params.flag(name).map(|f| f.unwrap_or(false));
    let (id, ..) = start(c, Work::Upgrade { only_ours: flag("only_needed")?, kernel: flag("kernel")? })?;
    data(json!({ "job": id }))
}

fn refresh(c: &Ctx) -> Handled {
    let work = if c.params.flag("repair")?.unwrap_or(false) { Work::Repair } else { Work::Refresh };
    let (id, ..) = start(c, work)?;
    data(json!({ "job": id }))
}

fn updates(c: &Ctx) -> Handled {
    let p = panel(c)?;
    let found = describe(c, &packages_in(c, Filter::Updatable)?)?;
    let row = |d: &Package| {
        json!({
            "package": d.name, "about": d.about, "version_installed": d.installed.as_deref().unwrap_or(""),
            "version_latest": d.latest.as_deref().unwrap_or(""), "kernel": packages::is_kernel(&d.name) as u8,
            "security": d.source.contains("-security") as u8,
        })
    };
    data(json!({
        "version": p.version, "newest": newest(&p), "can_update": p.can_update as u8, "looked": p.looked,
        "tier": tier(p.tier), "panel": frequency(p.panel), "system": frequency(p.system),
        "packages": found.iter().map(row).collect::<Vec<_>>(),
    }))
}

// ---- versions ----

fn versions(c: &Ctx) -> Handled {
    let Reply::Versions(all) = call(c, Op::Versions)? else { return Err(unexpected()) };
    let list = c.params.flag("packages")?.unwrap_or(false);
    let default = php_versions(c)?.into_iter().find(|p| p.default).map(|p| p.version);
    let own = panel(c)?.version;
    // Documented: 0 for what is not installed.
    let full = |names: &[&str]| names.iter().find_map(|n| all.get(*n)).map_or(json!(0), |v| json!(v));
    let short = |names: &[&str]| names.iter().find_map(|n| all.get(*n)).map_or(json!(0), |v| json!(upstream(v)));
    let mut php: Vec<Value> = vec![];
    for (name, version) in &all {
        if names::php_part(name).is_some_and(|(_, part)| part == "fpm") {
            php.push(json!(upstream(version)));
        }
    }
    if php.is_empty() {
        php.push(json!(0));
    }
    let of_default = default.map(|v| names::php_name(&v, "fpm"));
    let (system, system_version) = system();
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_owned();
    // The folder of the webmail program is called after its version.
    let webmail = std::fs::read_link("/usr/share/panelkeel/webmail").ok();
    let webmail = webmail.and_then(|p| Some(p.file_name()?.to_str()?.strip_prefix("webmail-")?.to_owned()));
    let mut answer = json!({
        "cpanel_and_whm": COMPATIBLE_WITH, "operating_system_name": system, "operating_system_version": system_version,
        "linux_kernel": kernel,
        "apache": short(&["apache2", "httpd"]),
        "apache_php_default_version": of_default.as_deref().map_or(json!(0), |n| short(&[n])),
        "apache_php_versions": php,
        "bind": short(&["bind9", "bind"]), "clamav": short(&["clamav-daemon", "clamd"]),
        // The one that the panel's own programs in PHP use.
        "cpanel_php": webmail.as_ref().map_or(json!(0), |_| own_php(&all)),
        "cron": full(&["cron"]), "cronie": full(&["cronie"]), "dovecot": short(&["dovecot-core", "dovecot"]),
        "easyapache": 0, "exim": short(&["exim4-base", "exim"]), "mailman": short(&["mailman3"]),
        "mariadb": short(&["mariadb-server"]), "mariadb_build": full(&["mariadb-server"]),
        "munin": short(&["munin"]), "mysql": short(&["mysql-server"]), "mysql_build": full(&["mysql-server"]),
        "nscd": full(&["nscd", "unscd"]), "openssh-server": full(&["openssh-server"]), "p0f": short(&["p0f"]),
        "postgresql": short(&["postgresql", "postgresql-server"]), "postgresql_build": full(&["postgresql", "postgresql-server"]),
        "powerdns": short(&["pdns-server", "pdns"]), "proftpd": short(&["proftpd-core", "proftpd"]), "pureftpd": short(&["pure-ftpd"]),
        "roundcube": webmail.map_or(json!(0), |v| json!(v)), "rsyslog": short(&["rsyslog"]),
        "spamd": short(&["spamd", "spamassassin"]),
    });
    if list {
        let (ours, others): (Vec<_>, Vec<_>) =
            all.iter().filter(|(n, _)| *n != "panelkeel").partition(|(n, _)| names::documented(n).is_some());
        let row = |(n, v): (&String, &String)| format!("{n}-{v}");
        answer["cpanel_packages"] = json!([format!("panelkeel-{own}")]);
        answer["ea_4_packages"] = ours.into_iter().map(row).collect();
        answer["os_packages"] = others.into_iter().map(row).collect();
    }
    data(answer)
}

/// The version of the distribution, which carries its name: `2:8.3+93ubuntu2`.
fn own_php(all: &BTreeMap<String, String>) -> Value {
    if names::only_php().is_some() {
        return all.get("php-fpm").map_or(json!(0), |v| json!(upstream(v)));
    }
    let name = all.get("php-fpm").map(|v| format!("php{}-fpm", upstream(v)));
    name.and_then(|n| all.get(&n)).map_or(json!(0), |v| json!(upstream(v)))
}

fn system() -> (String, String) {
    let text = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let field = |name: &str| {
        let line = text.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix('='));
        line.unwrap_or_default().trim_matches('"').to_owned()
    };
    (field("ID"), field("VERSION_ID"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_lose_what_the_distribution_added() {
        for (own, short) in [
            ("2.4.58-1ubuntu8.8", "2.4.58"),
            ("1:10.11.14-0ubuntu0.24.04.1", "10.11.14"),
            ("16+257build1.1", "16"),
            ("8.4.16-1+0~20251218.31+ubuntu24.04~1.gbp", "8.4.16"),
            ("1.0", "1.0"),
        ] {
            assert_eq!(upstream(own), short);
        }
    }

    #[test]
    fn a_whole_version_has_two_meanings() {
        assert_eq!(existing(vec!["ea-php81".into()]).unwrap(), ["php8.1-common"]);
        assert!(real(vec!["ea-php81".into()]).unwrap().contains(&"php8.1-fpm".into()));
    }
}
