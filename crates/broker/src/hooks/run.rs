//! Runs hooks: what they get, what they answer, and what follows from it.

use super::{Event, events, module_file};
use crate::{Failure, internal, reject};
use panelkeel_proto::Outcome;
use panelkeel_proto::hooks::{FUNCTIONS, Hook, Kind, New};
use panelkeel_runner::{Job, Runner, User};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Documented as the place for modules of others.
pub(super) const MODULES: &str = "/var/cpanel/perl5/lib";
const PERL: &str = "/usr/bin/perl";
const MODULE_HOST: &str = include_str!("module.pl");
/// For all hooks of one stage together. Whoever asked waits for them.
const BUDGET: Duration = Duration::from_secs(150);
const MOST_OUTPUT: u64 = 1 << 20;
/// Hooks at the same time for one account.
const PER_ACCOUNT: usize = 8;

static RUNNING: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());

struct Turn<'a>(&'a str);

impl<'a> Turn<'a> {
    fn take(user: &'a str) -> Result<Self, Failure> {
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        let mine = running.entry(user.into()).or_default();
        if user != "root" && *mine >= PER_ACCOUNT {
            return reject("Too many functions of this account are running.");
        }
        *mine += 1;
        Ok(Self(user))
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut running = RUNNING.lock().unwrap_or_else(|e| e.into_inner());
        match running.get_mut(self.0) {
            Some(n) if *n > 1 => *n -= 1,
            _ => {
                running.remove(self.0);
            }
        }
    }
}

/// The hooks that were registered when an operation began. The same ones count at its end.
#[derive(Default)]
pub(crate) struct Hooked {
    events: Vec<(Vec<Hook>, Event)>,
    /// The account that a function is for. All other events run their hooks as root.
    account: Option<User>,
    pub(super) user: String,
}

enum Answer {
    Good,
    /// Logged, and nothing else.
    Bad(String),
    /// The program asks to stop the event.
    Bailout(String),
    None(NoAnswer),
}

/// It could not run, or not to its end.
struct NoAnswer {
    started: bool,
    why: String,
}

fn not_started(why: impl ToString) -> NoAnswer {
    NoAnswer { started: false, why: why.to_string() }
}

fn not_finished(why: impl ToString) -> NoAnswer {
    NoAnswer { started: true, why: why.to_string() }
}

impl Hooked {
    pub(super) fn new(events: Vec<(Vec<Hook>, Event)>, account: Option<User>, user: &str) -> Self {
        Self { events, account, user: user.into() }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub(super) fn count(&self, stage: &str) -> usize {
        self.events.iter().flat_map(|(hooks, _)| hooks).filter(|h| h.stage == stage).count()
    }

    pub(crate) fn wants(&self, stage: &str) -> bool {
        self.count(stage) > 0
    }

    pub(crate) fn add_data(&mut self, more: &Value) {
        for (_, event) in &mut self.events {
            if let (Value::Object(data), Value::Object(more)) = (&mut event.data, more) {
                data.extend(more.clone());
            }
        }
    }

    pub(super) fn set_output(&mut self, output: Value) {
        if self.events.iter().any(|(_, e)| e.category != FUNCTIONS) {
            // Documented: the same data as the function's answer.
            return self.add_data(&output);
        }
        for (_, event) in &mut self.events {
            event.data["output"] = output.clone();
        }
    }

    /// For events with other data at their end.
    pub(super) fn set_data(&mut self, data: &Value) {
        self.events.iter_mut().for_each(|(_, event)| event.data = data.clone());
    }

    /// An error is the refusal of a hook, for the caller to read.
    pub(crate) fn before(&self, runner: &dyn Runner) -> Result<(), Failure> {
        self.may_begin(runner, "pre")
    }

    pub(super) fn may_begin(&self, runner: &dyn Runner, stage: &str) -> Result<(), Failure> {
        if self.count(stage) == 0 {
            return Ok(());
        }
        let _turn = Turn::take(&self.user)?;
        let until = Instant::now() + BUDGET;
        let mut ran: Vec<(&Hook, &Event)> = vec![];
        for (hooks, event) in &self.events {
            for hook in hooks.iter().filter(|h| h.stage == stage) {
                let Some(why) = self.refusal(runner, hook, event, until) else {
                    ran.push((hook, event));
                    continue;
                };
                panelkeel_log::warn!("hook {} refused {}::{}: {why}", hook.id, event.category, event.event);
                // Documented: those that ran before it, the last one first.
                let until = Instant::now() + BUDGET / 2;
                for (hook, event) in ran.iter().rev() {
                    if let Some(code) = &hook.rollback {
                        self.note(hook, "rollback", self.call(runner, hook, code, event, until));
                    }
                }
                return reject(format!("A hook on this server refused this: {why}"));
            }
        }
        Ok(())
    }

    fn refusal(&self, runner: &dyn Runner, hook: &Hook, event: &Event, until: Instant) -> Option<String> {
        let parts = [("check", hook.check.as_ref()), ("hook", Some(&hook.hook))];
        let blocking = hook.blocking && events::can_refuse(&event.category, &event.event);
        for (what, code) in parts {
            let Some(code) = code else { continue };
            match self.call(runner, hook, code, event, until) {
                Answer::Good => {}
                Answer::Bailout(why) if blocking => return Some(why),
                // Undocumented. A program that must agree first did not, so the event does not happen.
                Answer::None(no) if blocking => {
                    panelkeel_log::warn!("the {what} of hook {} gave no answer: {}", hook.id, no.why);
                    let what = if no.started { "did not finish" } else { "could not be started" };
                    return Some(format!("A program that must agree to it {what}."));
                }
                other => {
                    self.note(hook, what, other);
                    if what == "check" {
                        return None;
                    }
                }
            }
        }
        None
    }

    /// Nothing happens if the operation failed.
    pub(crate) fn after(mut self, runner: &dyn Runner, outcome: &Outcome) {
        let Ok(reply) = outcome else { return };
        for (_, event) in &mut self.events {
            events::end(event, reply);
        }
        self.run_stage(runner, "post");
    }

    /// A stage that can refuse nothing.
    pub(super) fn run_stage(&self, runner: &dyn Runner, stage: &str) {
        if self.count(stage) == 0 {
            return;
        }
        // The event is over, so nobody can be told to wait.
        let _turn = Turn::take(&self.user);
        let until = Instant::now() + BUDGET;
        for (hooks, event) in &self.events {
            for hook in hooks.iter().filter(|h| h.stage == stage) {
                if let Some(code) = &hook.check {
                    match self.call(runner, hook, code, event, until) {
                        Answer::Good => {}
                        other => {
                            self.note(hook, "check", other);
                            continue;
                        }
                    }
                }
                self.note(hook, "hook", self.call(runner, hook, &hook.hook, event, until));
            }
        }
    }

    fn note(&self, hook: &Hook, what: &str, answer: Answer) {
        let why = match answer {
            Answer::Good => return,
            Answer::Bad(why) | Answer::Bailout(why) | Answer::None(NoAnswer { why, .. }) => why,
        };
        panelkeel_log::warn!("the {what} of hook {} for {}::{} failed: {why}", hook.id, hook.category, hook.event);
    }

    fn call(&self, runner: &dyn Runner, hook: &Hook, code: &str, event: &Event, until: Instant) -> Answer {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Answer::None(not_started("no time was left for it"));
        }
        // Documented: scripts can get root's rights, modules never.
        let as_root = hook.kind == Kind::Script && hook.escalate && event.category == FUNCTIONS;
        let user = self.account.filter(|_| !as_root);
        let name = if user.is_some() { self.user.as_str() } else { "root" };
        let context = json!({ "category": hook.category, "event": hook.event, "stage": hook.stage, "point": "main" });
        let input = match hook.kind {
            Kind::Script => json!({ "context": context, "data": event.data, "hook": described(hook) }),
            Kind::Module => json!([context, event.data]),
        };
        let done = start(runner, hook.kind, code, &input, user.map(|u| (u, name)), left);
        match (done, hook.kind) {
            (Err(e), _) => Answer::None(e),
            (Ok(text), Kind::Script) => script_answer(&text),
            (Ok(text), Kind::Module) => module_answer(&text),
        }
    }
}

/// Its own settings, which a script gets too.
fn described(h: &Hook) -> Value {
    json!({
        "id": h.id, "category": h.category, "event": h.event, "stage": h.stage, "exectype": h.kind, "hook": h.hook,
        "check": h.check, "rollback": h.rollback, "blocking": h.blocking as u8, "escalateprivs": h.escalate as u8,
        "weight": h.weight,
    })
}

/// Fails with what the owner should read. The answer is on the first output.
fn start(
    runner: &dyn Runner,
    kind: Kind,
    code: &str,
    input: &Value,
    user: Option<(User, &str)>,
    time_limit: Duration,
) -> Result<String, NoAnswer> {
    let (program, args): (&str, Vec<String>) = match kind {
        Kind::Script => {
            // Undocumented how it is taken apart. No shell sees it, so quotes mean nothing.
            let mut words = code.split_whitespace();
            (words.next().unwrap_or_default(), words.map(Into::into).collect())
        }
        Kind::Module => {
            let (file, sub) = module_file(code).map_err(|_| not_started("its name is not valid"))?;
            // Again each time: somebody may have changed the rights since it was registered.
            runner.check_file(Path::new(&file)).map_err(not_started)?;
            let module = code.strip_suffix(sub).and_then(|m| m.strip_suffix("::")).unwrap_or_default();
            (PERL, ["-I", MODULES, "-e", MODULE_HOST, module, sub].map(Into::into).into())
        }
    };
    let (name, home) = match user {
        Some((_, name)) => (name, format!("/home/{name}")),
        None => ("root", "/root".into()),
    };
    let env = [
        ("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"),
        ("HOME", &home),
        ("USER", name),
        ("LOGNAME", name),
        ("LANG", "C.UTF-8"),
    ];
    let job = Job {
        program: program.into(),
        args,
        env: env.map(|(k, v)| (k.into(), v.into())).into(),
        folder: "/".into(),
        user: user.map(|(u, _)| u),
        time_limit,
        most_output: MOST_OUTPUT,
    };
    let done = runner.run(&job, input.to_string().as_bytes()).map_err(not_started)?;
    if let Some(why) = done.stopped {
        return Err(not_finished(format!("it was stopped: {why:?}")));
    }
    let output = String::from_utf8_lossy(&done.output).trim().to_owned();
    // A program that died without a word about it.
    if done.code != Some(0) && output.is_empty() {
        let errors = short(&String::from_utf8_lossy(&done.errors));
        return Err(not_finished(format!("it ended with code {:?}: {errors}", done.code)));
    }
    Ok(output)
}

/// One line that is safe to show and to log.
fn short(text: &str) -> String {
    let text: String = text.trim().chars().map(|c| if c.is_control() { ' ' } else { c }).take(500).collect();
    text.trim().into()
}

fn bailout(text: &str) -> Option<Answer> {
    let (before, after) = text.split_once("BAILOUT")?;
    let why = short(after);
    Some(Answer::Bailout(if why.is_empty() { short(before) } else { why }))
}

/// Documented: `1 message` or `0 message` on one line.
fn script_answer(text: &str) -> Answer {
    if let Some(stop) = bailout(text) {
        return stop;
    }
    match text.strip_prefix('1') {
        Some(rest) if !rest.starts_with(|c: char| c.is_ascii_digit()) => Answer::Good,
        _ if text.is_empty() => Answer::Bad("it gave no answer".into()),
        _ => Answer::Bad(short(text.strip_prefix('0').unwrap_or(text))),
    }
}

fn module_answer(text: &str) -> Answer {
    let Ok(answer) = serde_json::from_str::<Value>(text) else {
        return Answer::None(not_finished("it gave no answer"));
    };
    let error = answer["error"].as_str().unwrap_or_default();
    if !error.is_empty() {
        return bailout(error).unwrap_or_else(|| Answer::Bad(short(error)));
    }
    let good = match &answer["got"][0] {
        Value::Null => false,
        Value::String(s) => !s.is_empty() && s != "0",
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::Bool(b) => *b,
        _ => true,
    };
    if good { Answer::Good } else { Answer::Bad(short(answer["got"][1].as_str().unwrap_or("it gave no reason"))) }
}

/// Whether root may run this for others.
pub(super) fn check(runner: &dyn Runner, kind: Kind, code: &str) -> Result<(), Failure> {
    crate::validate::line("hook", code, 1000).map_err(Failure::Rejected)?;
    let result: io::Result<_> = match kind {
        Kind::Script => runner.check(Path::new(code.split_whitespace().next().unwrap_or_default())),
        Kind::Module => runner.check_file(Path::new(&module_file(code)?.0)),
    };
    result.map(|_| ()).or_else(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => reject(format!("This program cannot be a hook: {e}.")),
        io::ErrorKind::NotFound => reject(format!("There is no file for “{code}”.")),
        _ => Err(internal("look at the program")(e)),
    })
}

/// Asks a script or a module for its hooks, as documented.
pub(super) fn describe(runner: &dyn Runner, kind: Kind, code: &str) -> Result<Vec<New>, Failure> {
    let code = match kind {
        Kind::Script => format!("{code} --describe"),
        Kind::Module => format!("{code}::describe"),
    };
    check(runner, kind, &code)?;
    let input = if kind == Kind::Module { json!([]) } else { Value::Null };
    let text = start(runner, kind, &code, &input, None, Duration::from_secs(30))
        .map_err(|e| Failure::Rejected(format!("It did not describe its hooks: {}", short(&e.why))))?;
    let answer: Value = serde_json::from_str(&text).unwrap_or_default();
    let list = match kind {
        Kind::Script => &answer,
        Kind::Module => match answer["error"].as_str() {
            Some(e) if !e.is_empty() => return reject(format!("It did not describe its hooks: {}", short(e))),
            _ => &answer["got"][0],
        },
    };
    let Some(list) = list.as_array().filter(|l| !l.is_empty()) else {
        return reject("It did not describe its hooks: there is no list in its answer.");
    };
    list.iter().map(described_hook).collect()
}

fn described_hook(from: &Value) -> Result<New, Failure> {
    let text = |key: &str| match &from[key] {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some((*b as u8).to_string()),
        _ => None,
    };
    let required =
        |key: &str| text(key).ok_or_else(|| Failure::Rejected(format!("The description of a hook has no “{key}”.")));
    let known = [
        "category",
        "event",
        "stage",
        "hook",
        "exectype",
        "check",
        "rollback",
        "blocking",
        "escalateprivs",
        "weight",
        "notes",
    ];
    if let Some(other) = from.as_object().and_then(|o| o.keys().find(|k| !known.contains(&k.as_str()))) {
        panelkeel_log::warn!("the description of a hook has “{}”, which has no effect", short(other));
    }
    let flag = |key: &str| text(key).is_some_and(|t| t != "0");
    Ok(New {
        category: required("category")?,
        event: required("event")?,
        stage: required("stage")?,
        kind: match required("exectype")?.as_str() {
            "script" => Kind::Script,
            "module" => Kind::Module,
            _ => return reject("The “exectype” of a hook must be “script” or “module”."),
        },
        hook: required("hook")?,
        check: text("check"),
        rollback: text("rollback"),
        blocking: flag("blocking"),
        escalate: flag("escalateprivs"),
        weight: text("weight").and_then(|w| w.parse().ok()),
        notes: text("notes").unwrap_or_default(),
    })
}
