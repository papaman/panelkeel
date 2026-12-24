//! What the log keeps of each request and of each program that the broker runs.

use crate::Panel;
use crate::system::System;
use panelkeel_log::{Context, Guard, Level, Limiter, enter, tidy, write};
use panelkeel_proto::external::Proven;
use panelkeel_proto::ssl::{self, AgentOp};
use panelkeel_proto::{Auth, Failure, Op, Outcome, Request, backup, db, hooks, plugins, session::user_of, terminal};
use serde_json::json;
use std::ffi::OsStr;
use std::sync::LazyLock;
use std::time::Instant;

/// Entries that one customer or stranger can cause in a minute.
static OTHERS: LazyLock<Limiter> = LazyLock::new(|| Limiter::new(120));

pub struct Record {
    caller: String,
    operation: String,
    uid: u32,
    /// Set unless the administrator asks: whom the entry counts for.
    source: Option<String>,
    /// Whom it counts for if the sign-in fails.
    stranger: String,
    /// Asked all the time, and only worth a line if it fails.
    routine: bool,
    started: Instant,
    _request: Guard,
}

impl Record {
    /// `name` is what a program of the panel calls the request. Leave it out for anyone else.
    pub fn begin<S: System>(panel: &Panel<S>, request: &Request, uid: u32, name: Option<Context>) -> Self {
        let context = name.filter(Context::is_sound).unwrap_or_else(|| Context::new(""));
        let caller = match &request.auth {
            // Some people type their password where the name belongs.
            Auth::Password { user, ip, .. } if !panel.knows(user) => format!("Password(unknown name from {ip})"),
            Auth::Dav { user, service, ip, .. } if !panel.knows_dav(user, *service) => {
                format!("Dav(unknown name from {ip})")
            }
            other => format!("{other:?}"),
        };
        let stranger = match &request.auth {
            Auth::Token { ip, .. }
            | Auth::AccountToken { ip, .. }
            | Auth::Password { ip, .. }
            | Auth::Session { ip, .. }
            | Auth::Code { ip, .. }
            | Auth::Dav { ip, .. }
            | Auth::Nobody { ip }
            | Auth::External(Proven { ip, .. })
            | Auth::WebCall { ip, .. }
            | Auth::SignInAddress { ip, .. } => crate::security::guard::source(*ip).to_string(),
            Auth::LocalRoot | Auth::LocalUser | Auth::AutoSsl | Auth::LoginGuard | Auth::Transport => {
                format!("uid {uid}")
            }
        };
        let administrator = match &request.auth {
            Auth::LocalRoot | Auth::AutoSsl | Auth::Transport => true,
            Auth::Token { user, .. } | Auth::Password { user, .. } => user == "root",
            Auth::External(Proven { login, .. }) => login == "root",
            Auth::Session { id, .. } | Auth::SignInAddress { id, .. } => user_of(id) == "root",
            Auth::LocalUser | Auth::LoginGuard | Auth::Code { .. } | Auth::AccountToken { .. } => false,
            Auth::Dav { .. } | Auth::Nobody { .. } | Auth::WebCall { .. } => false,
        };
        let record = Self {
            caller,
            // Passwords and tokens print as hidden.
            operation: tidy(&format!("{:?}", request.op)),
            uid,
            source: (!administrator).then(|| stranger.clone()),
            stranger,
            routine: matches!(
                request.op,
                Op::Ssl(ssl::Op::Agent(AgentOp::Hello { .. } | AgentOp::NextWork))
                    // Around every function. The hooks that run leave their own entries.
                    | Op::Hooks(hooks::Op::Before(_) | hooks::Op::BeforeServer(_) | hooks::Op::After { .. })
                    // With every screen.
                    | Op::Plugins(plugins::Op::Menu | plugins::Op::Icon { .. })
                    | Op::Backup(backup::Op::Agent(backup::AgentOp::Next))
                    | Op::Db(db::Op::ToolInUse { .. })
                    | Op::Terminal(terminal::Op::StillOpen { .. })
            ),
            started: Instant::now(),
            _request: enter(context),
        };
        // Without this, an operation that never ends would leave no trace.
        write(Level::Debug, "begin", json!({ "caller": record.caller, "operation": record.operation }));
        record
    }

    pub fn end(self, outcome: &Outcome) {
        let (result, reason) = match outcome {
            Ok(_) => ("ok", String::new()),
            Err(Failure::AccessDenied) => ("access denied", String::new()),
            Err(Failure::MissingPrivilege(p)) => ("missing privilege", p.clone()),
            Err(Failure::Rejected(m)) => ("rejected", tidy(m)),
        };
        let source =
            if matches!(outcome, Err(Failure::AccessDenied)) { Some(&self.stranger) } else { self.source.as_ref() };
        if source.is_some_and(|s| !OTHERS.allows(s)) {
            return;
        }
        let level = match outcome {
            Ok(_) if self.routine => Level::Debug,
            Ok(_) => Level::Info,
            Err(_) => Level::Warn,
        };
        write(
            level,
            "operation",
            json!({
                "caller": self.caller, "uid": self.uid, "operation": self.operation, "result": result,
                "reason": reason, "ms": milliseconds(self.started),
            }),
        );
    }
}

fn milliseconds(since: Instant) -> u64 {
    since.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

/// A program that the broker runs. Arguments never hold a secret; standard
/// input may, so it is not even mentioned.
pub(crate) struct Command {
    line: String,
    started: Instant,
}

impl Command {
    pub(crate) fn new<S: AsRef<OsStr>>(program: &str, args: &[S]) -> Self {
        let args: Vec<_> = args.iter().map(|a| a.as_ref().to_string_lossy()).collect();
        let line = tidy(&format!("{program} {}", args.join(" ")));
        write(Level::Debug, "command begins", json!({ "command": line }));
        Self { line, started: Instant::now() }
    }

    fn note(&self, level: Level, result: &str, output: &str) {
        let fields = json!({
            "command": self.line, "result": result, "output": tidy(output), "ms": milliseconds(self.started),
        });
        write(level, "command", fields);
    }

    /// A program that changes the system.
    pub(crate) fn done(&self) {
        self.note(Level::Info, "ok", "");
    }

    pub(crate) fn failed(&self, output: &str) {
        self.note(Level::Warn, "failed", output);
    }

    /// A program that mostly asks questions, where “no” is an answer too.
    pub(crate) fn tool(&self, success: bool, output: &str) {
        self.note(Level::Debug, if success { "ok" } else { "failed" }, output);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FakeSystem, store::Store};
    use panelkeel_proto::{Secret, session::Service};

    fn record(auth: Auth, op: Op) -> Record {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        Record::begin(&Panel::new(store, FakeSystem::default()), &Request { auth, op }, 0, None)
    }

    #[test]
    fn secrets_stay_out() {
        let ip = "192.0.2.7".parse().unwrap();
        let password =
            |user: &str| Auth::Password { user: user.into(), password: "pw-1".into(), service: Service::Admin, ip };
        let typed = record(password("my secret"), Op::Privileges);
        assert_eq!(typed.caller, "Password(unknown name from 192.0.2.7)");
        assert_eq!(record(password("root"), Op::Privileges).caller, "Password(\"root\" from 192.0.2.7)");
        let set = record(Auth::LocalRoot, Op::SetPassword { user: "bob".into(), password: Secret("pw-2".into()) });
        assert!(set.operation.contains("bob") && !set.operation.contains("pw-2"));
        // A private key in the field for the certificate.
        let key = "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----".to_owned();
        let op = ssl::Op::AddCertificate { account: "bob".into(), name: "x".into(), certificate: key };
        let stored = record(Auth::LocalRoot, Op::Ssl(op));
        assert!(!stored.operation.contains("abc"), "{}", stored.operation);
    }

    #[test]
    fn only_strangers_and_customers_are_limited() {
        let token = || Auth::Token { user: "root".into(), token: "x".into(), ip: "::1".parse().unwrap() };
        assert_eq!(record(token(), Op::Privileges).source, None);
        assert_eq!(record(token(), Op::Privileges).stranger, "::");
        assert_eq!(record(Auth::LocalUser, Op::Privileges).source.as_deref(), Some("uid 0"));
    }
}
