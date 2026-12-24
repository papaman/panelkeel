//! What the log keeps of each web request. Never a value that the caller sent:
//! addresses, forms and headers can hold passwords, tokens and sessions.

use axum::http::{HeaderValue, header, request::Parts};
use axum::response::Response;
use panelkeel_api::Params;
use panelkeel_log::{Context, Level, Limiter, tidy, write};
use panelkeel_proto::dynamic;
use serde_json::{Value, json};
use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Instant;

/// Entries for one address in a minute. A billing system can need many.
static LIMIT: LazyLock<Limiter> = LazyLock::new(|| Limiter::new(600));

/// Goes with a response, for the log only.
#[derive(Clone)]
pub struct Answer(Value);

impl Answer {
    pub fn new(function: &str, params: &Params, answer: Option<&Value>) -> Self {
        // API 1 puts its result in "metadata", and UAPI at the top.
        let failed = answer.is_none_or(|a| a["metadata"]["result"] == 0 || a["status"] == 0);
        let reason = answer.filter(|_| failed).map(|a| match &a["errors"] {
            Value::Null => a["metadata"]["reason"].as_str().unwrap_or_default().to_owned(),
            errors => errors.as_array().into_iter().flatten().filter_map(Value::as_str).collect::<Vec<_>>().join(" "),
        });
        Self(json!({
            "function": tidy(&format!("\"{function}\"")).trim_matches('"'), "parameters": names(params),
            "result": if failed { "failed" } else { "ok" }, "reason": reason.map(|r| tidy(&r)),
        }))
    }
}

/// The names of the parameters. A name without a value can be a secret that
/// was sent in a wrong form, so only the usual ones are kept.
fn names(params: &Params) -> Vec<&str> {
    let usual = |n: &str| n.len() <= 40 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    params.iter().filter(|(name, value)| usual(name) && !value.is_empty()).map(|(name, _)| name).collect()
}

/// The path without the secret names of sessions and dynamic names.
fn place(path: &str) -> String {
    let part = |p: &str| match p.len() {
        _ if p.starts_with("cpsess") => "cpsess…".to_owned(),
        32 if p.bytes().all(|b| b.is_ascii_hexdigit()) => "session…".to_owned(),
        n if n > 64 => format!("[{n} bytes]"),
        _ => p.to_owned(),
    };
    // A device can also be set up with more after the secret.
    if path.contains(dynamic::PATH) {
        return format!("/{}/…", dynamic::PATH);
    }
    tidy(&path.split('/').map(part).collect::<Vec<_>>().join("/"))
}

pub struct Record {
    pub name: Context,
    entry: Value,
    ip: IpAddr,
    started: Instant,
}

impl Record {
    pub fn begin(service: &str, parts: &Parts, ip: IpAddr) -> Self {
        let agent = parts.headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or_default();
        let entry = json!({
            "service": service, "ip": ip.to_canonical().to_string(), "method": parts.method.as_str(),
            "path": place(parts.uri.path()), "agent": agent.chars().take(200).collect::<String>(),
        });
        Self { name: Context::new(""), entry, ip, started: Instant::now() }
    }

    pub fn end(mut self, response: &mut Response) {
        // So that somebody with a problem can say which request it was.
        if let Ok(value) = HeaderValue::from_str(&self.name.request) {
            response.headers_mut().insert("x-panelkeel-request", value);
        }
        self.entry["status"] = response.status().as_u16().into();
        self.entry["ms"] = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX).into();
        let mut failed = response.status().is_server_error();
        if let Some(Answer(Value::Object(answer))) = response.extensions_mut().remove() {
            failed |= answer["result"] == "failed";
            self.entry.as_object_mut().into_iter().for_each(|e| e.extend(answer.clone()));
        }
        // The files of the screens are the same for everybody.
        let level = match self.entry["path"].as_str() {
            Some(p) if p.starts_with("/assets/") && !failed => Level::Debug,
            _ if failed => Level::Warn,
            _ => Level::Info,
        };
        if LIMIT.allows(&self.ip.to_canonical().to_string()) {
            let _request = panelkeel_log::enter(self.name);
            write(level, "request", self.entry);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_and_tokens_stay_out() {
        assert_eq!(place("/cpsess0123456789/execute/DNS/parse_zone"), "/cpsess…/execute/DNS/parse_zone");
        assert_eq!(place(&format!("/{}/adminer/", "a1".repeat(16))), "/session…/adminer/");
        assert_eq!(place(&format!("/{}", "a".repeat(70))), "/[70 bytes]");
        assert_eq!(place("/cpanelwebcall/abc123"), "/cpanelwebcall/…");
        assert_eq!(place("/cpanelwebcall/abc123/../abc123"), "/cpanelwebcall/…");
        let sent = [("user", "bob"), ("password", "pw"), ("hunter2", ""), ("a b", "c")];
        let params = Params::new(sent.map(|(k, v)| (k.to_owned(), v.to_owned())));
        assert_eq!(names(&params), ["user", "password"]);
        let Answer(refused) =
            Answer::new("passwd", &params, Some(&json!({"metadata": {"result": 0, "reason": "No."}})));
        assert_eq!((&refused["result"], &refused["reason"]), (&json!("failed"), &json!("No.")));
        let Answer(good) = Answer::new("DNS::x", &params, Some(&json!({"status": 1, "errors": null, "data": "s"})));
        assert_eq!((&good["result"], &good["reason"]), (&json!("ok"), &Value::Null));
    }
}
