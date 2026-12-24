//! Hooks: programs of the server's owner that run before or after something
//! happens here. A program before an event can also refuse it.
//!
//! Hooks never run while the state is locked. So the caller is checked twice:
//! before the first program runs, and again when the operation itself runs.

mod events;
mod run;

pub(crate) use run::Hooked;

use crate::{Caller, Failure, Inner, Panel, internal, random_text, reject, system::System, validate};
use panelkeel_proto::hooks::{Changes, FUNCTIONS, Function, Hook, Kind, Op, Reply, SERVER_FUNCTIONS, ServerFunction};
use panelkeel_proto::{Op as AnyOp, Outcome, Reply as AnyReply, Secret, ssl::AgentOp};
use panelkeel_runner::{Runner, User};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::time::{Duration, Instant};

const MOST_HOOKS: usize = 1000;
/// How long the panel waits for the end of a function that has hooks after it.
const TICKET_LIFETIME: Duration = Duration::from_secs(600);
const TICKETS_PER_USER: usize = 50;

/// This part of the state file, in the order of registration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    hooks: Vec<Hook>,
}

/// Functions that have begun and have hooks for their end.
#[derive(Default)]
pub(crate) struct Live(HashMap<String, (Instant, Hooked)>);

/// Something that happens, with the names and values that are documented for it.
#[derive(Debug, Clone)]
pub(crate) struct Event {
    category: String,
    event: String,
    data: Value,
}

impl<S: System> Inner<S> {
    /// The hooks of these events. As root, unless the events are functions of an account.
    fn hooked(&self, events: Vec<Event>, account: Option<User>, user: &str) -> Hooked {
        let all = &self.store.state.hooks.hooks;
        let of = |e: &Event| {
            let mut found: Vec<Hook> = all
                .iter()
                .filter(|h| h.enabled && h.category == e.category && events::same(&h.category, &h.event, &e.event))
                .cloned()
                .collect();
            found.sort_by_key(|h| h.weight);
            found
        };
        let events = events.into_iter().map(|e| (of(&e), e)).filter(|(found, _)| !found.is_empty()).collect();
        Hooked::new(events, account, user)
    }
}

/// The hooks of an operation. None if the caller may not do it anyway.
pub(crate) fn of<S: System>(p: &Inner<S>, caller: &Caller, op: &AnyOp) -> Hooked {
    if p.store.state.hooks.hooks.is_empty() {
        return Hooked::default();
    }
    p.hooked(events::of(p, caller, op), None, "root")
}

/// The caller must have checked the current password.
pub(crate) fn of_password<S: System>(p: &Inner<S>, user: &str, new: &Secret) -> Hooked {
    p.hooked(vec![events::password(user, new)], None, "root")
}

pub(crate) fn of_agent<S: System>(p: &Inner<S>, op: &AgentOp) -> Hooked {
    if p.store.state.hooks.hooks.is_empty() {
        return Hooked::default();
    }
    p.hooked(events::of_agent(p, op), None, "root")
}

impl<S: System> Panel<S> {
    /// Hooks on functions run beside the operations of the function, so they have operations of their own.
    pub(crate) fn hook_operation(&self, caller: Caller, op: Op) -> Outcome {
        match op {
            Op::Before(function) => self.function_begins(&caller, function),
            Op::BeforeServer(function) => self.server_function_begins(&caller, function),
            // Taken out before anybody is asked to sign in.
            Op::After { .. } => Err(Failure::AccessDenied),
            Op::Describe { kind, code } => {
                caller.need("all")?;
                run::describe(&*self.runner, kind, &code).map(Reply::Described)
            }
            Op::Raise { category, event, stage } => {
                caller.need("all")?;
                // Undocumented what the data is. The command that asks for this takes none.
                let hooked = self.lock().hooked(vec![Event { category, event, data: Value::Null }], None, "root");
                if events::is_before(&stage) {
                    hooked.may_begin(&*self.runner, &stage)?;
                } else {
                    hooked.run_stage(&*self.runner, &stage);
                }
                Ok(Reply::Raised { hooks: hooked.count(&stage) })
            }
            op => run(&mut self.lock(), &*self.runner, &caller, op),
        }
        .map(AnyReply::Hooks)
    }

    fn function_begins(&self, caller: &Caller, f: Function) -> Result<Reply, Failure> {
        let inner = self.lock();
        caller.may_use(&f.account)?;
        let a = inner.account(&f.account)?;
        let user = User { uid: a.uid, gid: inner.system.group_id(&f.account).map_err(internal("look up the user"))? };
        let good = |s: &str| (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !good(&f.module) || !good(&f.function) {
            // There is no such function, so there is no hook for it.
            return Ok(Reply::Begun { ticket: None });
        }
        crate::people::note(
            &inner,
            caller,
            &f.account,
            if f.older { 2 } else { 3 },
            &format!("{}::{}", f.module, f.function),
        );
        let args: serde_json::Map<String, Value> = f.args.into_iter().map(|(k, v)| (k, v.into())).collect();
        let event = Event {
            category: FUNCTIONS.into(),
            event: format!("{}::{}::{}", if f.older { "Api2" } else { "UAPI" }, f.module, f.function),
            data: json!({ "args": args, "output": null, "user": f.account }),
        };
        let hooked = inner.hooked(vec![event], Some(user), &f.account);
        self.begin(inner, hooked)
    }

    fn server_function_begins(&self, caller: &Caller, f: ServerFunction) -> Result<Reply, Failure> {
        let inner = self.lock();
        let found = SERVER_FUNCTIONS.iter().find(|(name, ..)| *name == f.function);
        let Some((_, category, event)) = found.filter(|(name, ..)| events::may_use(&inner, caller, name, &f.args))
        else {
            return Ok(Reply::Begun { ticket: None });
        };
        // How the answer should look is no matter of the event, and it has no passwords.
        let kept = |k: &str| !k.starts_with("api.") && k != "pass" && !k.to_ascii_lowercase().contains("password");
        let data = f.args.into_iter().filter(|(k, _)| kept(k)).map(|(k, v)| (k, v.into()));
        let data = Value::Object(data.collect());
        let event = Event { category: (*category).into(), event: (*event).into(), data };
        let hooked = inner.hooked(vec![event], None, "root");
        self.begin(inner, hooked)
    }

    fn begin(&self, mut inner: std::sync::MutexGuard<'_, Inner<S>>, hooked: Hooked) -> Result<Reply, Failure> {
        if hooked.count("post") == 0 {
            drop(inner);
            hooked.before(&*self.runner)?;
            return Ok(Reply::Begun { ticket: None });
        }
        let live = &mut inner.hooks.0;
        live.retain(|_, (began, _)| began.elapsed() < TICKET_LIFETIME);
        let mine = |(_, (_, h)): &(&String, &(Instant, Hooked))| h.user == hooked.user;
        if live.iter().filter(mine).count() >= TICKETS_PER_USER {
            // Server functions that failed left theirs behind. They must not keep out the next one.
            let oldest = live.iter().filter(mine).min_by_key(|(_, (began, _))| *began).map(|(t, _)| t.clone());
            match oldest.filter(|_| hooked.user == "root") {
                Some(ticket) => _ = live.remove(&ticket),
                None => return reject("Too many functions of this account are running."),
            }
        }
        drop(inner);
        hooked.before(&*self.runner)?;
        let ticket = random_text(32, b"abcdefghijklmnopqrstuvwxyz0123456789").map_err(internal("begin"))?;
        self.lock().hooks.0.insert(ticket.clone(), (Instant::now(), hooked));
        Ok(Reply::Begun { ticket: Some(ticket) })
    }

    /// The hooks of an event that a part of the panel raises by itself. `data` is only asked for if there
    /// are any. For the account, they run with its rights.
    pub(crate) fn event(
        &self,
        category: &str,
        event: &str,
        account: Option<&str>,
        data: impl FnOnce(&Inner<S>) -> Value,
    ) -> Hooked {
        let inner = self.lock();
        let wanted = |h: &Hook| h.enabled && h.category == category && events::same(category, &h.event, event);
        if !inner.store.state.hooks.hooks.iter().any(wanted) {
            return Hooked::default();
        }
        let user = account.map(|name| {
            let uid = inner.account(name).map_err(|e| format!("{e:?}"))?.uid;
            Ok::<_, String>(User { uid, gid: inner.system.group_id(name).map_err(|e| e.to_string())? })
        });
        let user = match user.transpose() {
            Ok(user) => user,
            // Never as root instead.
            Err(e) => {
                panelkeel_log::error!("the hooks for {category}::{event} do not run: {e}");
                return Hooked::default();
            }
        };
        let event = Event { category: category.into(), event: event.into(), data: data(&inner) };
        inner.hooked(vec![event], user, account.unwrap_or("root"))
    }

    /// An error is the refusal of a hook, which only some events allow.
    pub(crate) fn begin_stage(&self, hooked: &Hooked, stage: &str) -> Result<(), Failure> {
        hooked.may_begin(&*self.runner, stage)
    }

    /// With new data, if there is any for this stage.
    pub(crate) fn end_stage(&self, mut hooked: Hooked, stage: &str, data: Option<Value>) {
        if let Some(data) = data {
            hooked.set_data(&data);
        }
        hooked.run_stage(&*self.runner, stage);
    }

    /// The panel's own programs report the end of a function. The ticket works once.
    pub(crate) fn function_ended(&self, ticket: &str, output: Option<Value>) -> Outcome {
        let found = self.lock().hooks.0.remove(ticket);
        let Some((_, mut hooked)) = found.filter(|(began, _)| began.elapsed() < TICKET_LIFETIME) else {
            return Err(Failure::AccessDenied);
        };
        if output.is_none() {
            panelkeel_log::warn!("the answer of a function was too long for its hooks, which get none");
        }
        hooked.set_output(output.unwrap_or_default());
        hooked.run_stage(&*self.runner, "post");
        Ok(AnyReply::Hooks(Reply::Ended))
    }
}

/// Root's operations on the list of hooks. A hook runs with root's rights, so nobody else may touch it.
fn run<S: System>(p: &mut Inner<S>, runner: &dyn Runner, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    caller.need("all")?;
    let save = |p: &mut Inner<S>, hooks: Vec<Hook>| p.save(|s| s.hooks.hooks = hooks).map(|_| ());
    let mut hooks = p.store.state.hooks.hooks.clone();
    let find = |hooks: &[Hook], id: &str| {
        let missing = || Failure::Rejected(format!("There is no hook with the ID “{}”.", id.escape_debug()));
        hooks.iter().position(|h| h.id == id).ok_or_else(missing)
    };
    match op {
        Op::List => {
            hooks.sort_by(|a, b| {
                let key = |h: &Hook| (h.category.clone(), h.event.clone(), order(&h.stage), h.stage.clone(), h.weight);
                key(a).cmp(&key(b))
            });
            Ok(Reply::Hooks(hooks))
        }
        Op::Add(new) => {
            if hooks.len() >= MOST_HOOKS {
                return reject("There are too many hooks on this server.");
            }
            let same = |h: &Hook| h.category == new.category && h.event == new.event && h.stage == new.stage;
            let last = hooks.iter().filter(|h| same(h)).map(|h| h.weight).max().unwrap_or(0);
            if hooks.iter().any(|h| same(h) && h.kind == new.kind && h.hook == new.hook) {
                return reject("This hook is registered already. Delete it first to change it.");
            }
            let id = random_text(24, b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_")
                .map_err(internal("generate an ID"))?;
            let hook = Hook {
                id,
                category: new.category,
                event: new.event,
                stage: new.stage,
                kind: new.kind,
                hook: new.hook,
                check: new.check.filter(|t| !t.is_empty()),
                rollback: new.rollback.filter(|t| !t.is_empty()),
                blocking: new.blocking,
                escalate: new.escalate,
                enabled: true,
                weight: new.weight.unwrap_or(last.saturating_add(100)),
                notes: new.notes,
            };
            check(runner, &hook)?;
            let notes = no_effect(&hook);
            hooks.push(hook.clone());
            save(p, hooks)?;
            Ok(Reply::Added { hook, notes })
        }
        Op::Remove { id } => {
            let at = find(&hooks, &id)?;
            hooks.remove(at);
            save(p, hooks)?;
            Ok(Reply::Removed)
        }
        Op::Edit { id, changes } => {
            let at = find(&hooks, &id)?;
            let hook = &mut hooks[at];
            let Changes { kind, hook: code, check: before, rollback, stage, escalate, enabled, weight, notes } =
                changes;
            // A hook whose program is gone can still be disabled or get a note.
            let to_check =
                kind.is_some() || code.is_some() || before.is_some() || rollback.is_some() || stage.is_some();
            let optional =
                |old: Option<String>, new: Option<String>| new.map_or(old, |n| Some(n).filter(|t| !t.is_empty()));
            hook.kind = kind.unwrap_or(hook.kind);
            hook.hook = code.unwrap_or_else(|| hook.hook.clone());
            hook.check = optional(hook.check.take(), before);
            hook.rollback = optional(hook.rollback.take(), rollback);
            hook.stage = stage.unwrap_or_else(|| hook.stage.clone());
            hook.escalate = escalate.unwrap_or(hook.escalate);
            hook.enabled = enabled.unwrap_or(hook.enabled);
            hook.weight = weight.unwrap_or(hook.weight);
            hook.notes = notes.unwrap_or_else(|| hook.notes.clone());
            validate::line("note", &hook.notes, 2000).map_err(Failure::Rejected)?;
            if hook.kind == Kind::Module && hook.escalate {
                return reject("A module cannot run with root's rights. Only a script can.");
            }
            if to_check {
                check(runner, hook)?;
            }
            let hook = hook.clone();
            save(p, hooks)?;
            Ok(Reply::Changed(hook))
        }
        Op::Reorder { ids } => {
            if ids.is_empty() {
                return reject("Name at least one hook.");
            }
            let mut weights = vec![];
            for (n, id) in ids.iter().enumerate() {
                let weight = (n as u32 + 1) * 100;
                if weights.iter().any(|(i, _)| i == id) {
                    return reject("A hook is named twice.");
                }
                let at = find(&hooks, id)?;
                hooks[at].weight = weight;
                weights.push((id.clone(), weight));
            }
            save(p, hooks)?;
            Ok(Reply::Ordered(weights))
        }
        // See `hook_operation`.
        Op::Describe { .. } | Op::Raise { .. } | Op::Before(_) | Op::BeforeServer(_) | Op::After { .. } => {
            Err(Failure::AccessDenied)
        }
    }
}

/// Before, then everything between, then after.
fn order(stage: &str) -> u8 {
    match stage {
        "pre" => 0,
        "post" => 2,
        _ => 1,
    }
}

/// Everything about a hook that could be wrong, and its programs.
fn check(runner: &dyn Runner, h: &Hook) -> Result<(), Failure> {
    let name = |s: &str| {
        // Documented for the names of events.
        (1..=128).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_:-".contains(&b))
    };
    for (what, text) in [("category", &h.category), ("event", &h.event), ("stage", &h.stage)] {
        if !name(text) {
            return reject(format!("The {what} may have letters, digits, “_”, “:” and “-” only."));
        }
    }
    validate::line("note", &h.notes, 2000).map_err(Failure::Rejected)?;
    if h.kind == Kind::Module && h.escalate {
        return reject("A module cannot run with root's rights. Only a script can.");
    }
    for code in [Some(&h.hook), h.check.as_ref(), h.rollback.as_ref()].into_iter().flatten() {
        run::check(runner, h.kind, code)?;
    }
    Ok(())
}

/// What the owner should know: settings and events without an effect here.
fn no_effect(h: &Hook) -> Vec<String> {
    let mut notes = vec![];
    let function = h.category == FUNCTIONS;
    let known = events::RAISED.iter().find(|(c, e)| *c == h.category && events::same(c, e, &h.event));
    let raised = function && (h.event.starts_with("UAPI::") || h.event.starts_with("Api2::")) || known.is_some();
    let has_stage = events::stages(&h.category, &h.event).contains(&h.stage.as_str());
    if !raised {
        notes.push(format!("this server has no event {}::{} yet, so the hook will not run", h.category, h.event));
    } else if !has_stage {
        notes.push(format!("this event has no stage “{}”, so the hook will not run", h.stage));
    }
    let can_refuse = raised && events::can_refuse(&h.category, &h.event);
    if h.blocking && !(can_refuse && events::is_before(&h.stage)) {
        let why = if can_refuse || !raised {
            "only a hook in a stage before the event can refuse it"
        } else {
            "no hook can refuse this event"
        };
        notes.push(format!("“blocking” has no effect, because {why}"));
    }
    if h.escalate && !function {
        notes.push("“escalateprivs” has no effect, because this event runs its hooks as root anyway".into());
    }
    if h.rollback.is_some() && !(can_refuse && events::is_before(&h.stage)) {
        notes.push("“rollback” has no effect, because only an event that a hook refuses is rolled back".into());
    }
    notes
}

/// The file of a module, where this server looks for modules.
fn module_file(code: &str) -> Result<(String, &str), Failure> {
    let part = |s: &str| {
        !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            && !s.starts_with(|c: char| c.is_ascii_digit())
    };
    match code.rsplit_once("::") {
        Some((module, sub)) if code.len() <= 200 && part(sub) && module.split("::").all(part) => {
            Ok((format!("{}/{}.pm", run::MODULES, module.replace("::", "/")), sub))
        }
        _ => reject(format!("“{}” is not the name of a subroutine, such as MyApp::Hooks::add.", code.escape_debug())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FakeSystem, store::Store};
    use panelkeel_proto::hooks::{New, Output};
    use panelkeel_proto::{Auth, Limits, Request, domains};
    use panelkeel_runner::{Done, Job, Stopped};
    use std::io;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    /// The programs that ran, as path with arguments, user id and input.
    type Ran = Arc<Mutex<Vec<(String, Option<u32>, Value)>>>;

    /// What a script says is in its name.
    struct Fake(Ran);

    impl Runner for Fake {
        fn check(&self, program: &Path) -> io::Result<PathBuf> {
            self.check_file(program)
        }

        fn check_file(&self, file: &Path) -> io::Result<PathBuf> {
            if file.starts_with("/home") {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            Ok(file.into())
        }

        fn run(&self, job: &Job, input: &[u8]) -> io::Result<Done> {
            let line = [job.program.display().to_string(), job.args.join(" ")].join(" ");
            let input = serde_json::from_slice(input).unwrap();
            self.0.lock().unwrap().push((line.trim().into(), job.user.map(|u| u.uid), input));
            let output = match job.program.to_str().unwrap() {
                "/x/stop" => "BAILOUT not today",
                "/x/bad" => "0 no luck",
                "/x/gone" => return Err(io::ErrorKind::NotFound.into()),
                "/x/describe" => {
                    r#"[{"category":"Passwd","event":"ChangePasswd","stage":"pre","hook":"/x/a --b",
                         "exectype":"script","blocking":1,"weight":"7"}]"#
                }
                _ => "1 fine",
            };
            let stopped = (job.program == Path::new("/x/slow")).then_some(Stopped::TimeLimit);
            Ok(Done { code: Some(0), stopped, output: output.into(), errors: vec![] })
        }
    }

    fn panel() -> (Panel<FakeSystem>, Ran, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        let ran = Ran::default();
        (Panel::new(store, FakeSystem::default()).with_runner(Fake(ran.clone())), ran, dir)
    }

    fn root(p: &Panel<FakeSystem>, op: AnyOp) -> Outcome {
        p.handle(Request { auth: Auth::LocalRoot, op }, true)
    }

    fn new(event: &str, stage: &str, hook: &str) -> New {
        let (category, event) = event.split_once("/").unwrap();
        New {
            category: category.into(),
            event: event.into(),
            stage: stage.into(),
            kind: Kind::Script,
            hook: hook.into(),
            check: None,
            rollback: None,
            blocking: false,
            escalate: false,
            weight: None,
            notes: String::new(),
        }
    }

    fn add(p: &Panel<FakeSystem>, hook: New) -> (Hook, Vec<String>) {
        match root(p, AnyOp::Hooks(Op::Add(hook))).unwrap() {
            AnyReply::Hooks(Reply::Added { hook, notes }) => (hook, notes),
            other => panic!("{other:?}"),
        }
    }

    fn create(user: &str) -> AnyOp {
        AnyOp::CreateAccount {
            user: user.into(),
            domain: format!("{user}.example"),
            password: Some(Secret("first-pass".into())),
            contact_email: String::new(),
            package: "default".into(),
        }
    }

    fn lines(ran: &Ran) -> Vec<String> {
        ran.lock().unwrap().drain(..).map(|(line, ..)| line).collect()
    }

    fn begin(account: &str, function: &str, args: &[(&str, &str)]) -> AnyOp {
        let args = args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let (older, module, function) = (false, "Email".into(), function.into());
        AnyOp::Hooks(Op::Before(Function { account: account.into(), older, module, function, args }))
    }

    #[test]
    fn an_account_is_an_event_with_two_stages() {
        let (p, ran, _d) = panel();
        add(&p, new("Whostmgr/Accounts::Create", "post", "/x/after --add"));
        add(&p, new("Whostmgr/Accounts::Create", "pre", "/x/before"));
        root(&p, create("bob")).unwrap();
        {
            let ran = ran.lock().unwrap();
            assert_eq!((ran[0].0.as_str(), ran[0].1, ran.len()), ("/x/before", None, 2));
            let context =
                json!({ "category": "Whostmgr", "event": "Accounts::Create", "stage": "pre", "point": "main" });
            assert_eq!(ran[0].2["context"], context);
            assert_eq!(ran[0].2["data"]["domain"], "bob.example");
            assert_eq!(ran[0].2["hook"]["hook"], "/x/before");
            assert_eq!((ran[1].0.as_str(), &ran[1].2["data"]["ip"]), ("/x/after --add", &json!("192.0.2.1")));
            assert!(!format!("{ran:?}").contains("first-pass"));
        }
        lines(&ran);
        let raise = Op::Raise { category: "Whostmgr".into(), event: "Accounts::Create".into(), stage: "post".into() };
        let raised = root(&p, AnyOp::Hooks(raise)).unwrap();
        assert!(matches!(raised, AnyReply::Hooks(Reply::Raised { hooks: 1 })));
        assert_eq!(lines(&ran), ["/x/after --add"]);
        // It fails, so only the programs before it run.
        root(&p, create("bob")).unwrap_err();
        assert_eq!(lines(&ran), ["/x/before"]);
    }

    #[test]
    fn a_hook_refuses_and_the_others_are_rolled_back() {
        let (p, ran, _d) = panel();
        let event = "Whostmgr/Accounts::Create";
        for name in ["one", "two"] {
            add(&p, New { rollback: Some(format!("/x/undo {name}")), ..new(event, "pre", &format!("/x/{name}")) });
        }
        let (stop, _) = add(&p, New { blocking: true, ..new(event, "pre", "/x/stop") });
        add(&p, new(event, "pre", "/x/last"));
        let Err(Failure::Rejected(why)) = root(&p, create("bob")) else { panic!() };
        assert_eq!(why, "A hook on this server refused this: not today");
        assert_eq!(lines(&ran), ["/x/one", "/x/two", "/x/stop", "/x/undo two", "/x/undo one"]);
        assert!(p.lock().store.state.accounts.is_empty());

        // Switched off, it does not count.
        let changes = Changes { enabled: Some(false), ..Default::default() };
        root(&p, AnyOp::Hooks(Op::Edit { id: stop.id, changes })).unwrap();
        root(&p, create("bob")).unwrap();
        assert_eq!(lines(&ran), ["/x/one", "/x/two", "/x/last"]);
    }

    #[test]
    fn only_a_blocking_hook_that_says_so_can_refuse() {
        for (hook, blocking, passes) in [
            ("/x/stop", false, true),
            ("/x/bad", true, true),
            ("/x/slow", false, true),
            ("/x/gone", false, true),
            // They should have agreed first.
            ("/x/slow", true, false),
            ("/x/gone", true, false),
        ] {
            let (p, _, _d) = panel();
            add(&p, New { blocking, ..new("Whostmgr/Accounts::Create", "pre", hook) });
            assert_eq!(root(&p, create("bob")).is_ok(), passes, "{hook} {blocking}");
        }
        // A check decides whether the hook runs, and can refuse too.
        let (p, ran, _d) = panel();
        add(&p, New { check: Some("/x/bad".into()), ..new("Whostmgr/Accounts::Create", "pre", "/x/a") });
        root(&p, create("bob")).unwrap();
        assert_eq!(lines(&ran), ["/x/bad"]);
        let stop = Some("/x/stop".into());
        add(&p, New { check: stop, blocking: true, ..new("Whostmgr/Accounts::Create", "pre", "/x/b") });
        root(&p, create("carol")).unwrap_err();
        assert_eq!(lines(&ran), ["/x/bad", "/x/stop"]);
    }

    #[test]
    fn functions_run_their_hooks_as_the_account() {
        let (p, ran, _d) = panel();
        root(&p, create("bob")).unwrap();
        root(&p, create("carol")).unwrap();
        let uid = p.lock().store.state.accounts["bob"].uid;
        add(&p, new("Cpanel/UAPI::Email::add_pop", "pre", "/x/own"));
        add(&p, New { escalate: true, ..new("Cpanel/UAPI::Email::add_pop", "pre", "/x/root") });
        add(&p, new("Cpanel/UAPI::Email::add_pop", "post", "/x/after"));
        let bob = |op| p.handle_local_user(Request { auth: Auth::LocalUser, op }, uid);
        let begun = bob(begin("bob", "add_pop", &[("email", "x")])).unwrap();
        let AnyReply::Hooks(Reply::Begun { ticket: Some(ticket) }) = begun else { panic!() };
        {
            let ran = ran.lock().unwrap();
            assert_eq!([ran[0].1, ran[1].1], [Some(uid), None]);
            assert_eq!(ran[0].2["data"], json!({ "args": { "email": "x" }, "output": null, "user": "bob" }));
        }
        lines(&ran);
        let end = |ticket: &str| {
            let output = Output(Some(json!("done")));
            AnyOp::Hooks(Op::After { ticket: ticket.into(), output })
        };
        // The sign-in may be gone by now, but nobody can use a ticket twice or guess one.
        bob(end("wrong")).unwrap_err();
        bob(end(&ticket)).unwrap();
        bob(end(&ticket)).unwrap_err();
        assert_eq!(ran.lock().unwrap()[0].2["data"]["output"], "done");
        assert_eq!(lines(&ran), ["/x/after"]);
        // Another account, and names that are not names.
        assert_eq!(bob(begin("carol", "add_pop", &[])).unwrap_err(), Failure::MissingPrivilege("cpanel-api".into()));
        bob(begin("bob", "add_pop::x", &[])).unwrap();
        assert!(lines(&ran).is_empty());
    }

    #[test]
    fn nobody_without_the_right_starts_a_program() {
        let (p, ran, _d) = panel();
        root(&p, create("bob")).unwrap();
        root(&p, create("carol")).unwrap();
        for event in ["Whostmgr/Accounts::Remove", "Passwd/ChangePasswd", "Whostmgr/ParkAdmin::park"] {
            add(&p, new(event, "pre", "/x/a"));
        }
        let uid = p.lock().store.state.accounts["bob"].uid;
        let bob = |op| p.handle_local_user(Request { auth: Auth::LocalUser, op }, uid);
        let password = || Secret("second-pass".into());
        let park = |account: &str| {
            let (account, domain) = (account.into(), "new.example".into());
            AnyOp::Domains(domains::Op::AddAlias { account, domain, on: None })
        };
        let change = |old: &str| {
            let (old, new) = (Secret(old.into()), password());
            AnyOp::Session(panelkeel_proto::session::Op::ChangePassword { user: "bob".into(), old, new })
        };
        for op in [
            AnyOp::RemoveAccount { user: "carol".into(), keep_dns: false },
            AnyOp::RemoveAccount { user: "bob".into(), keep_dns: false },
            AnyOp::SetPassword { user: "carol".into(), password: password() },
            park("carol"),
            change("wrong"),
        ] {
            bob(op).unwrap_err();
        }
        root(&p, AnyOp::RemoveAccount { user: "nobody".into(), keep_dns: false }).unwrap_err();
        assert!(lines(&ran).is_empty());
        // What bob may do does run them.
        bob(change("first-pass")).unwrap();
        assert_eq!(ran.lock().unwrap()[0].2["data"]["new_password"], "second-pass");
        lines(&ran);
        root(
            &p,
            AnyOp::AddPackage { name: "wide".into(), limits: Limits { parked_domains: None, ..Default::default() } },
        )
        .unwrap();
        root(&p, AnyOp::ChangePackage { user: "bob".into(), package: "wide".into() }).unwrap();
        bob(park("bob")).unwrap();
        let data = json!({ "user": "bob", "new_domain": "new.example", "target_domain": "bob.example" });
        assert_eq!(ran.lock().unwrap()[0].2["data"], data);
    }

    #[test]
    fn a_reseller_starts_hooks_only_for_its_own_accounts() {
        use panelkeel_proto::resellers::Op as Reseller;
        let (p, ran, _dir) = panel();
        for user in ["rita", "bob"] {
            root(&p, crate::every::create(user)).unwrap();
        }
        let acls = ["create-acct", "suspend-acct", "viewglobalpackages"].map(String::from).into();
        root(&p, AnyOp::Resellers(Reseller::Add { user: "rita".into(), own_itself: false })).unwrap();
        root(&p, AnyOp::Resellers(Reseller::SetPrivileges { user: "rita".into(), acls })).unwrap();
        assert_eq!(p.lock().system.resellers.file, "rita:create-acct,suspend-acct,viewglobalpackages\n");
        for event in ["Accounts::Create", "Accounts::suspendacct"] {
            add(&p, new(&format!("Whostmgr/{event}"), "pre", "/x/a"));
        }
        lines(&ran);
        let rita = |op| {
            let service = panelkeel_proto::session::Service::Admin;
            let ip = "192.0.2.10".parse().unwrap();
            let auth = Auth::Password { user: "rita".into(), password: "rita-password".into(), service, ip };
            p.handle(Request { auth, op }, false)
        };
        let account = |user: &str, owner: Option<&str>| {
            AnyOp::Resellers(Reseller::CreateAccount {
                user: user.into(),
                domain: format!("{user}.example"),
                password: Some(Secret("a-long-password".into())),
                contact_email: String::new(),
                package: "default".into(),
                owner: owner.map(Into::into),
                reseller: false,
                feature_list: None,
                more: Default::default(),
            })
        };
        let suspend = |user: &str| AnyOp::SuspendAccount {
            user: user.into(),
            reason: String::new(),
            lock: false,
            leave_ftp: false,
        };
        assert!(rita(account("carol", Some("root"))).is_err());
        assert!(rita(suspend("bob")).is_err() && rita(suspend("nobody")).is_err() && rita(suspend("rita")).is_err());
        assert_eq!(lines(&ran), Vec::<String>::new());
        rita(account("carol", None)).unwrap();
        assert_eq!(lines(&ran).len(), 1);
        rita(suspend("carol")).unwrap();
        assert_eq!(lines(&ran).len(), 1);
        root(&p, AnyOp::Resellers(Reseller::Remove { user: "rita".into() })).unwrap();
        assert_eq!(p.lock().system.resellers.file, "");
    }

    #[test]
    fn registration_checks_what_it_gets() {
        let (p, _, dir) = panel();
        let event = "Whostmgr/Accounts::Create";
        let (first, notes) = add(&p, new(event, "post", "/x/a"));
        let (second, _) = add(&p, new(event, "post", "/x/b"));
        assert_eq!((first.weight, second.weight, first.id.len(), notes.len()), (100, 200, 24, 0));
        let module = |hook: &str| New { kind: Kind::Module, ..new(event, "post", hook) };
        for bad in [
            new(event, "post", "/x/a"),
            new(event, "post", "/home/bob/a"),
            new("Whostmgr/Accounts Create", "post", "/x/c"),
            New { check: Some("/home/bob/a".into()), ..new(event, "post", "/x/c") },
            New { notes: "a\nb".into(), ..new(event, "post", "/x/c") },
            module("/x/a"),
            module("../../x::a"),
            module("My::App::a; b"),
            New { escalate: true, ..module("My::App::a") },
        ] {
            let text = format!("{bad:?}");
            assert!(root(&p, AnyOp::Hooks(Op::Add(bad))).is_err(), "{text}");
        }
        // Accepted, with a word about what will not happen.
        assert_eq!(add(&p, new("Whostmgr/Lang::PHP::set_handler", "post", "/x/a")).1.len(), 1);
        let useless = New { blocking: true, escalate: true, ..new(event, "post", "/x/c") };
        assert_eq!(add(&p, useless).1.len(), 2);
        let order = |ids: &[&str]| AnyOp::Hooks(Op::Reorder { ids: ids.iter().map(|s| s.to_string()).collect() });
        root(&p, order(&[&second.id, &first.id])).unwrap();
        root(&p, order(&[&first.id, "x"])).unwrap_err();
        root(&p, order(&[&first.id, &first.id])).unwrap_err();
        let saved = Store::open(&dir.path().join("state.json"), "").unwrap().state.hooks.hooks;
        assert_eq!(saved.iter().map(|h| h.weight).take(2).collect::<Vec<_>>(), [200, 100]);

        let describe = |code: &str| root(&p, AnyOp::Hooks(Op::Describe { kind: Kind::Script, code: code.into() }));
        let AnyReply::Hooks(Reply::Described(found)) = describe("/x/describe").unwrap() else { panic!() };
        assert_eq!((found[0].hook.as_str(), found[0].blocking, found[0].weight), ("/x/a --b", true, Some(7)));
        describe("/x/a").unwrap_err();
        describe("/home/bob/describe").unwrap_err();
    }

    #[test]
    fn every_name_is_known_once_with_its_stages() {
        for (function, category, event) in SERVER_FUNCTIONS {
            assert!(events::RAISED.contains(&(*category, *event)), "{function}");
        }
        assert!(events::same("ModSecurity", "modsec_add_rule", "ModSecurity::modsec_add_rule"));
        assert!(!events::same("ModSecurity", "modsec_add_rule", "ModSecurity::modsec_add_vendor"));
        let (p, _, _dir) = panel();
        let notes = |event: &str, stage: &str| {
            let hook = New { blocking: true, ..new(event, stage, &format!("/x/{event}/{stage}")) };
            add(&p, hook).1.join(" ")
        };
        assert_eq!(notes("PkgAcct/Create", "preFinalize"), "");
        assert!(notes("PkgAcct/Create", "post").contains("has no stage"));
        assert!(notes("ModSecurity/modsec_add_rule", "pre").contains("no hook can refuse this event"));
        assert!(notes("Whostmgr/Transfers::Session", "post").contains("only a hook in a stage before"));
    }

    #[test]
    fn server_functions_are_events_for_whoever_may_use_them() {
        let (p, ran, _dir) = panel();
        for user in ["bob", "carol"] {
            root(&p, create(user)).unwrap();
        }
        add(&p, new("Whostmgr/Accounts::Modify", "pre", "/x/before"));
        add(&p, new("Whostmgr/Accounts::Modify", "post", "/x/after"));
        // Documented as an event that nobody can stop.
        add(&p, New { blocking: true, ..new("ModSecurity/modsec_set_setting", "pre", "/x/stop") });
        let begin = |function: &str, args: &[(&str, &str)]| {
            let args = args.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            AnyOp::Hooks(Op::BeforeServer(ServerFunction { function: function.into(), args }))
        };
        let args = [("user", "bob"), ("MAXPASSENGERAPPS", "3"), ("password", "secret"), ("api.version", "1")];
        let begun = root(&p, begin("modifyacct", &args)).unwrap();
        let AnyReply::Hooks(Reply::Begun { ticket: Some(ticket) }) = begun else { panic!() };
        assert_eq!(ran.lock().unwrap()[0].2["data"], json!({ "user": "bob", "MAXPASSENGERAPPS": "3" }));
        root(&p, AnyOp::Hooks(Op::After { ticket, output: Output(Some(json!({ "domain": "bob.example" }))) })).unwrap();
        assert_eq!(ran.lock().unwrap()[1].2["data"]["domain"], "bob.example");
        assert_eq!(lines(&ran), ["/x/before", "/x/after"]);
        root(&p, begin("modsec_set_setting", &[])).unwrap();
        assert_eq!(lines(&ran), ["/x/stop"]);
        // No event, or no right to use it: nothing runs, and the function itself says why.
        let uid = p.lock().store.state.accounts["bob"].uid;
        for (function, args) in [("modifyacct", &[("user", "bob")][..]), ("modsec_set_setting", &[]), ("x", &[])] {
            let op = begin(function, args);
            let asked = p.handle_local_user(Request { auth: Auth::LocalUser, op }, uid);
            assert!(!matches!(asked, Ok(AnyReply::Hooks(Reply::Begun { ticket: Some(_) }))), "{function}");
        }
        root(&p, begin("modifyacct", &[("user", "nobody")])).unwrap();
        assert!(lines(&ran).is_empty());
        // Functions that failed do not use up the places.
        for _ in 0..TICKETS_PER_USER + 5 {
            root(&p, begin("modifyacct", &[("user", "bob")])).unwrap();
        }
    }

    #[test]
    fn more_operations_are_events() {
        use panelkeel_proto::{accounts::Op as Accounts, security, server, settings};
        let (p, ran, _dir) = panel();
        root(&p, create("bob")).unwrap();
        root(&p, AnyOp::Accounts(Accounts::AddEnhancement { name: "Gold".into(), id: "gold".into() })).unwrap();
        for (event, stage) in [
            ("AccountEnhancements::Assign", "post"),
            ("AccountEnhancements::Unassign", "pre"),
            ("Accounts::set_shell", "post"),
            ("TweakSettings::Main", "post"),
            ("Accounts::SiteIP::set", "pre"),
            ("Accounts::Rearrangeacct", "pre"),
        ] {
            let blocking = stage == "pre" && event.starts_with("Accounts::");
            add(
                &p,
                New { blocking, ..new(&format!("Whostmgr/{event}"), stage, if blocking { "/x/stop" } else { "/x/a" }) },
            );
        }
        let data = || ran.lock().unwrap().drain(..).map(|(.., i)| i["data"].clone()).collect::<Vec<_>>();
        root(&p, AnyOp::Accounts(Accounts::Assign { account: "bob".into(), name: "Gold".into() })).unwrap();
        root(&p, AnyOp::Accounts(Accounts::SetEnhancements { account: "bob".into(), names: Default::default() }))
            .unwrap();
        let gold = json!({ "id": "gold", "name": "Gold", "user": "bob" });
        assert_eq!(data(), [gold.clone(), gold]);
        root(&p, AnyOp::Security(security::Op::Shell { user: "bob".into(), set: Some(security::Shell::Full) }))
            .unwrap();
        let shell = data().remove(0);
        assert_eq!((&shell["user"], &shell["new_shell"]), (&json!("bob"), &json!("/bin/bash")));
        assert!(shell["rawout"].is_string() && shell["current_shell"] != shell["new_shell"]);
        let (module, key, value) = (settings::Module::Main, "skipoomcheck".into(), "1".into());
        root(&p, AnyOp::Settings(settings::Op::Set { module, key, value })).unwrap();
        assert_eq!(data(), [json!({})]);
        // These have a way of their own through the panel, and a hook can stop them there too.
        for op in [
            AnyOp::Server(server::Op::MoveAccount { account: "bob".into(), address: "192.0.2.2".parse().unwrap() }),
            AnyOp::Accounts(Accounts::Move { account: "bob".into(), root: "/home2".into() }),
        ] {
            let Err(Failure::Rejected(why)) = root(&p, op) else { panic!() };
            assert!(why.ends_with("not today"), "{why}");
        }
        assert_eq!(data()[0], json!({ "user": "bob", "oldip": "192.0.2.1", "newip": "192.0.2.2" }));

        let to = |name: &str| AnyOp::Db(panelkeel_proto::db::Op::UseServer { name: name.into() });
        add(&p, new("Whostmgr/RemoteMySQL::activate_profile", "post", "/x/a"));
        root(&p, to("missing")).unwrap_err();
        assert_eq!(data(), [json!({ "profile_name": "missing", "result": 0 })]);
        add(&p, New { blocking: true, ..new("Whostmgr/RemoteMySQL::activate_profile", "pre", "/x/stop") });
        let Err(Failure::Rejected(why)) = root(&p, to("localhost")) else { panic!() };
        assert!(why.ends_with("not today"), "{why}");
        data();

        use panelkeel_proto::profile::{Op as Purpose, Profile};
        add(&p, new("Whostmgr/Server::Type::Change::disable", "post", "/x/a"));
        add(&p, new("Whostmgr/Server::Type::Change::enable", "post", "/x/b"));
        let mail = Purpose::Activate { profile: Profile::Mail, optional: Default::default() };
        root(&p, AnyOp::Profile(mail)).unwrap();
        p.activate_next(std::time::Duration::ZERO);
        let gone = data();
        assert_eq!(gone.len(), 1, "nothing was switched on");
        let has = |field: &str, wanted: &str| gone[0][field].as_array().unwrap().contains(&json!(wanted));
        assert!(has("services", "httpd") && has("changed_roles", "Cpanel::Server::Type::Role::FTP::Change"));
    }

    #[test]
    fn parts_raise_events_of_their_own() {
        let (p, ran, _dir) = panel();
        root(&p, create("bob")).unwrap();
        let uid = p.lock().store.state.accounts["bob"].uid;
        for (event, stage) in [
            ("Stats/RunAll", "pre"),
            ("Stats/RunUser", "post"),
            ("DiskQuota/critical", "pre"),
            ("DiskQuota/warn", "pre"),
        ] {
            add(&p, new(event, stage, &format!("/x/{event}")));
        }
        p.lock().disk_levels.push(("bob".into(), "critical"));
        p.count_visits();
        let ran = ran.lock().unwrap();
        assert_eq!(ran[0].0, "/x/Stats/RunAll");
        let user = ran.iter().find(|(name, ..)| name == "/x/Stats/RunUser").unwrap();
        assert_eq!((user.1, &user.2["data"]["maindomain"]), (Some(uid), &json!("bob.example")));
        let disk = ran.iter().find(|(name, ..)| name.contains("DiskQuota")).unwrap();
        assert_eq!((disk.1, &disk.2["data"]["cpuser"]["USER"]), (None, &json!("bob")));
        assert_eq!(ran.len(), 3);
    }
}
