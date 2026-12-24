//! Test support: calls API functions through a broker that does not touch the
//! system, and compares each answer with the published names and types.

use panelkeel_api::Params;
pub use panelkeel_broker::backup::Lane;
use panelkeel_broker::store::Store;
pub use panelkeel_broker::{FakeSystem, Panel};
use panelkeel_proto::{Auth, Broker, Op, Outcome, Reply, Request, session};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;

mod record;

pub use panelkeel_broker::apps::FakeRunner;

pub mod authority;

/// Shared, so that a test can play the programs beside the broker.
pub struct Direct(pub Arc<Panel<FakeSystem>>);

impl Broker for Direct {
    fn call(&self, request: Request) -> io::Result<Outcome> {
        // Goes through JSON like the real socket does.
        let request: Request = serde_json::from_slice(&serde_json::to_vec(&request)?)?;
        let local = matches!(request, Request { auth: Auth::LocalRoot, .. });
        let outcome = self.0.handle(request, local);
        Ok(serde_json::from_slice(&serde_json::to_vec(&outcome)?)?)
    }
}

fn spec(name: &str) -> Value {
    let path = format!("{}/../../conformance/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// The published lists belong to others, so the public repository does not have them. Every call is still made there,
/// but names and types are only compared for our own functions.
fn published() -> bool {
    let path = |name| format!("{}/../../conformance/{name}.json", env!("CARGO_MANIFEST_DIR"));
    ["whmapi1", "uapi", "api2"].iter().all(|name| std::path::Path::new(&path(name)).exists())
}

/// The shapes of a published list, or none where we do not have it.
pub fn published_functions(name: &str) -> Option<Value> {
    published().then(|| spec(&format!("{name}.json"))["functions"].take())
}

/// The published functions, and the panel's own ones from `panelkeel.json`.
fn functions(name: &str) -> Value {
    let mut ours = spec("panelkeel.json");
    let own = ours[name].take();
    let mut all = published_functions(name).unwrap_or_else(|| json!({}));
    let all_names = all.as_object_mut().unwrap();
    for (function, shape) in own.as_object().unwrap() {
        assert!(function.to_lowercase().starts_with("/panelkeel"), "{function} needs a name of our own");
        assert!(all_names.insert(function.clone(), shape.clone()).is_none());
    }
    for (function, more) in ours["parameters"].as_object().unwrap().iter().filter(|(f, _)| f.starts_with('/')) {
        let Some(shape) = all_names.get_mut(function) else { continue };
        let more = more.as_array().unwrap().iter().map(|name| json!({ "name": name }));
        shape["params"].as_array_mut().unwrap().extend(more);
    }
    all
}

/// Joins the parts of an `allOf` into one object shape.
fn merged(shape: &Value) -> Value {
    let Some(parts) = shape.get("allOf").and_then(Value::as_array) else { return shape.clone() };
    let mut all = serde_json::Map::new();
    for part in parts {
        if let Value::Object(o) = merged(part) {
            all.extend(o);
        }
    }
    Value::Object(all)
}

/// Reports every difference between a value and its documented shape.
pub fn check(shape: &Value, value: &Value, at: &str, out: &mut Vec<String>) {
    // Documented in prose as null when not set.
    if value.is_null() && ([".suspendtime", ".expires_at", ".last_update_time"].iter().any(|n| at.ends_with(n))) {
        return;
    }
    // As in “integer enum:1,0,None”.
    if value.is_null() && shape.as_str().is_some_and(|t| t.ends_with(",None")) {
        return;
    }
    match shape {
        Value::Object(o) if o.len() == 1 && o.contains_key("allOf") => check(&merged(shape), value, at, out),
        Value::Object(o) if o.len() == 1 && (o.contains_key("oneOf") || o.contains_key("anyOf")) => {
            let options = o.values().next().unwrap().as_array().unwrap();
            let fits = options.iter().any(|s| {
                let mut e = vec![];
                check(s, value, at, &mut e);
                e.is_empty()
            });
            if !fits {
                out.push(format!("{at}: {value} fits none of the documented types"));
            }
        }
        // A list whose keys are names, such as domains.
        Value::Object(o) if o.len() == 1 && o.get("additionalProperties").is_some_and(|s| !s.is_boolean()) => {
            match value.as_object() {
                Some(v) => v.iter().for_each(|(k, v)| check(&o["additionalProperties"], v, &format!("{at}.{k}"), out)),
                None => out.push(format!("{at}: should be an object")),
            }
        }
        Value::Object(o) => {
            let Some(v) = value.as_object() else { return out.push(format!("{at}: should be an object")) };
            out.extend(o.keys().filter(|k| !v.contains_key(*k)).map(|k| format!("{at}.{k}: missing")));
            for (k, v) in v {
                match o.get(k) {
                    Some(s) => check(s, v, &format!("{at}.{k}"), out),
                    None => out.push(format!("{at}.{k}: not documented")),
                }
            }
        }
        Value::Array(item) => match value.as_array() {
            Some(rows) => rows.iter().for_each(|r| check(&item[0], r, &format!("{at}[]"), out)),
            None => out.push(format!("{at}: should be a list")),
        },
        Value::String(t) => {
            let (kind, choices) = t.split_once(" enum:").map_or((t.as_str(), None), |(k, c)| (k, Some(c)));
            let good = match kind {
                "string" => value.is_string(),
                "integer" => value.is_i64() || value.is_u64(),
                "number" => value.is_number(),
                "object" => value.is_object(),
                // The kinds of API 2, whose documentation shows numbers as text too, and null for nothing.
                "text" => value.is_string() || value.is_null(),
                "digits" => {
                    value.is_number() || value.is_null() || value.as_str().is_some_and(|t| t.parse::<f64>().is_ok())
                }
                "flag" => ["0", "1", ""].contains(&value.as_str().unwrap_or(&value.to_string())),
                _ => true,
            };
            let plain = value.as_str().map_or_else(|| value.to_string(), Into::into);
            if !good || choices.is_some_and(|c| !c.split(',').any(|c| c == plain)) {
                out.push(format!("{at}: {value} is not {t}"));
            }
        }
        _ => {}
    }
}

/// Differences we know about: function, then place.
const KNOWN: &[(&str, &str)] = &[
    ("applist", ".metadata.reason"),
    // The published chart and the shape of myprivs list slightly different names.
    ("myprivs", ".data.privileges[]"),
];

/// Calls functions as root, or as a reseller after `sign_in`, and remembers which ones were checked.
pub struct Client {
    pub broker: Direct,
    whm: Value,
    uapi: Value,
    api2: Value,
    called: BTreeSet<String>,
    /// The session of a reseller. Without one, root calls.
    session: Option<(String, String, session::Service)>,
    known: Vec<(String, String)>,
    _dir: tempfile::TempDir,
}

impl Default for Client {
    fn default() -> Self {
        Self::at("192.0.2.1")
    }
}

impl Client {
    /// A server with another address.
    pub fn at(address: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), address).unwrap();
        let system = FakeSystem::default();
        // By default every domain points to this server, so adding one is
        // allowed; a test about ownership sets the helper's answer itself.
        system.server.now.lock().unwrap().records_default = Some(Some(panelkeel_proto::watch::Records {
            addresses: vec![address.parse().unwrap()],
            ..Default::default()
        }));
        Self {
            broker: Direct(Arc::new(Panel::new(store, system))),
            whm: functions("whmapi1"),
            uapi: functions("uapi"),
            api2: published_functions("api2").unwrap_or_default(),
            called: BTreeSet::new(),
            session: None,
            known: KNOWN.iter().map(|(f, at)| (f.to_string(), at.to_string())).collect(),
            _dir: dir,
        }
    }
}

fn auth_of(session: &Option<(String, String, session::Service)>) -> Auth {
    let Some((id, token, service)) = session.clone() else { return Auth::LocalRoot };
    Auth::Session { id, security_token: token, service, ip: HERE }
}

const HERE: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 10));

fn params(pairs: &[(&str, &str)]) -> Params {
    Params::new(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())))
}

impl Client {
    pub fn new() -> Self {
        Self::default()
    }

    /// Accepts a difference from the documentation. Say why in a comment at the call.
    pub fn accept(&mut self, function: &str, at: &str) {
        self.known.push((function.into(), at.into()));
    }

    /// Changes how the pretended system behaves, or looks at it.
    pub fn system(&self, with: impl FnOnce(&mut FakeSystem)) {
        self.broker.0.with_system(with);
    }

    /// What the broker's thread for virus scans does, until nothing is left.
    pub fn finish_scans(&self) {
        let mut last = String::new();
        while self.broker.0.scan_files(&mut last) {}
    }

    /// Runs a broker operation directly as root.
    pub fn op(&self, op: Op) -> Reply {
        self.broker.0.handle(Request { auth: Auth::LocalRoot, op }, true).unwrap()
    }

    /// From now on this reseller calls the server functions, in a session of server management.
    pub fn sign_in(&mut self, user: &str, password: &str) {
        self.open(user, password, session::Service::Admin);
    }

    /// From now on the owner of this mailbox calls UAPI functions, in a session of webmail.
    pub fn open_mailbox(&mut self, login: &str, password: &str) {
        self.open(login, password, session::Service::Mail);
    }

    fn open(&mut self, user: &str, password: &str, service: session::Service) {
        let (user, password) = (user.into(), password.into());
        let auth = Auth::Password { user, password, service, ip: HERE };
        let answer = self.broker.0.handle(Request { auth, op: Op::Session(session::Op::SignIn) }, false);
        let Ok(Reply::Session(session::Reply::Session { id, security_token, .. })) = answer else {
            panic!("no sign-in: {answer:?}")
        };
        self.session = Some((id.0, security_token.0, service));
    }

    pub fn as_root(&mut self) {
        self.session = None;
    }

    pub fn call(&mut self, function: &str, pairs: &[(&str, &str)]) -> Value {
        match panelkeel_admin::dispatch(function, &params(pairs), &|| auth_of(&self.session), &self.broker) {
            panelkeel_admin::Response::Answer(answer) => answer,
            panelkeel_admin::Response::AccessDenied => panic!("{function}: access denied"),
        }
    }

    /// A server call that must succeed and match the documentation.
    pub fn good(&mut self, function: &str, pairs: &[(&str, &str)]) -> Value {
        let answer = self.call(function, pairs);
        assert_eq!(answer["metadata"]["result"], 1, "{function}: {answer}");
        let documented = self.whm[format!("/{function}")].clone();
        self.compare(function, &documented, pairs, &answer);
        answer
    }

    /// One of our own server functions, which must succeed. Returns `data`.
    pub fn own(&mut self, function: &str, pairs: &[(&str, &str)]) -> Value {
        assert!(function.starts_with("panelkeel_"), "{function} is documented by others");
        let answer = self.call(function, pairs);
        assert_eq!(answer["metadata"]["result"], 1, "{function}: {answer}");
        self.called.insert(function.into());
        answer["data"].clone()
    }

    /// A server call that must fail. Returns the reason.
    pub fn bad(&mut self, function: &str, pairs: &[(&str, &str)]) -> String {
        let answer = self.call(function, pairs);
        assert_eq!(answer["metadata"]["result"], 0, "{function}: {answer}");
        answer["metadata"]["reason"].as_str().unwrap().to_owned()
    }

    /// `function` is `Module/function`.
    pub fn uapi(&mut self, user: &str, function: &str, pairs: &[(&str, &str)]) -> Value {
        let (module, name) = function.split_once('/').expect("Module/function");
        // The list has functions a second time that are documented with a body too.
        let name = name.trim_end_matches(" [post]");
        match panelkeel_uapi::dispatch(module, name, user, &params(pairs), &|| auth_of(&self.session), &self.broker) {
            panelkeel_uapi::Response::Answer(answer) => answer,
            panelkeel_uapi::Response::AccessDenied => panic!("{function}: access denied"),
        }
    }

    /// A UAPI call that must succeed and match the documentation. Returns `data`.
    pub fn uapi_good(&mut self, user: &str, function: &str, pairs: &[(&str, &str)]) -> Value {
        let answer = self.uapi(user, function, pairs);
        assert_eq!(answer["status"], 1, "{function}: {answer}");
        let mut documented = self.uapi[format!("/{function}")].clone();
        // Only the data differs per function; the envelope is ours to test once.
        let response = documented["response"].take();
        // The newest modules are documented without the outer `result`.
        documented["response"] = response.pointer("/result/data").unwrap_or(&response["data"]).clone();
        self.compare(function, &documented, pairs, &answer["data"]);
        answer["data"].clone()
    }

    /// A UAPI call that must fail. Returns the first error.
    pub fn uapi_bad(&mut self, user: &str, function: &str, pairs: &[(&str, &str)]) -> String {
        let answer = self.uapi(user, function, pairs);
        assert_eq!(answer["status"], 0, "{function}: {answer}");
        answer["errors"][0].as_str().unwrap().to_owned()
    }

    /// A call of the older API 2. Returns `cpanelresult`.
    pub fn api2(&mut self, user: &str, function: &str, pairs: &[(&str, &str)]) -> Value {
        let (module, name) = function.split_once('/').expect("Module/function");
        let (params, auth) = (params(pairs), || auth_of(&self.session));
        match panelkeel_uapi::api2::dispatch(module, name, user, &params, &auth, &self.broker) {
            panelkeel_uapi::Response::Answer(mut answer) => answer["cpanelresult"].take(),
            panelkeel_uapi::Response::AccessDenied => panic!("{function}: access denied"),
        }
    }

    /// One that must succeed and match the documentation. Returns `data`.
    pub fn api2_good(&mut self, user: &str, function: &str, pairs: &[(&str, &str)]) -> Value {
        let answer = self.api2(user, function, pairs);
        assert_eq!(answer["event"]["result"], 1, "{function}: {answer}");
        let entry = &self.api2[function];
        if !published() {
            self.called.insert(function.into());
            return answer["data"].clone();
        }
        let names = entry["params"].as_array().unwrap_or_else(|| panic!("{function} is not a documented function"));
        let params: Vec<_> = names.iter().map(|n| serde_json::json!({ "name": n })).collect();
        let documented = serde_json::json!({ "params": params, "response": entry["data"] });
        self.compare(function, &documented, pairs, &answer["data"]);
        answer["data"].clone()
    }

    /// One that must fail. Returns the reason.
    pub fn api2_bad(&mut self, user: &str, function: &str, pairs: &[(&str, &str)]) -> String {
        let answer = self.api2(user, function, pairs);
        assert_eq!(answer["event"]["result"], 0, "{function}: {answer}");
        answer["error"].as_str().unwrap().to_owned()
    }

    fn compare(&mut self, function: &str, documented: &Value, pairs: &[(&str, &str)], answer: &Value) {
        if documented["params"].is_null() && !published() {
            self.called.insert(function.into());
            return;
        }
        let known =
            documented["params"].as_array().unwrap_or_else(|| panic!("{function} is not a documented function"));
        for (name, _) in pairs.iter().filter(|(n, _)| !n.starts_with("api.") && !n.starts_with("api2_")) {
            let base = name.trim_end_matches(|c: char| c.is_ascii_digit()).trim_end_matches('-');
            // Some are documented as `part*`, for `part1`, `part2` and so on.
            let counted = format!("{base}*");
            let found = known.iter().any(|p| p["name"] == *name || p["name"] == base || p["name"] == counted)
                || known.iter().filter_map(|p| p["name"].as_str()?.strip_suffix("_*")).any(|p| name.starts_with(p))
                // PROVIDERKEY stands for the key of any provider.
                || known.iter().any(|p| p["name"] == "PROVIDERKEY")
                // And this for any name that the caller chooses.
                || known.iter().any(|p| p["name"] == "datastore name");
            // The list has no parameters for functions documented with a request body.
            assert!(
                found || known.is_empty() && documented["method"] == "post",
                "{function}: “{name}” is not a documented parameter"
            );
        }
        let mut problems = vec![];
        check(&documented["response"], answer, "", &mut problems);
        problems.retain(|p| !self.known.iter().any(|(f, at)| f == function && p.contains(at.as_str())));
        assert!(problems.is_empty(), "{function} differs from the documentation:\n{}", problems.join("\n"));
        self.called.insert(function.into());
        let accepted: Vec<_> = self.known.iter().filter(|(f, _)| f == function).map(|(_, at)| at.as_str()).collect();
        record::answer(function, pairs, &accepted, answer);
    }

    /// Fails unless each function was checked by `good` or `uapi_good`.
    pub fn assert_all_checked<'a>(&self, functions: impl IntoIterator<Item = &'a str>) {
        let missing: Vec<_> = functions.into_iter().filter(|n| !self.called.contains(*n)).collect();
        assert!(missing.is_empty(), "no check for {missing:?}");
    }
}
