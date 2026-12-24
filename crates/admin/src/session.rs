//! Server functions (API 1) for single sign-on, and for UAPI calls through API 1.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_api::Params;
use panelkeel_proto::{Op, Reply, Secret, session, session::Service};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] =
    &[("cpanel", cpanel), ("create_user_session", create_user_session), ("uapi_cpanel", uapi_cpanel)];

/// A value that goes into an address as it is.
fn plain(name: &str, value: &str, others: &str) -> Result<(), String> {
    let good = value.len() <= 253 && value.chars().all(|c| c.is_ascii_alphanumeric() || others.contains(c));
    if good { Ok(()) } else { Err(format!("“{name}” is not valid.")) }
}

fn create_user_session(c: &Ctx) -> Handled {
    let p = c.params;
    let user = p.required("user")?;
    let (service, port) = match p.required("service")? {
        "cpaneld" => (Service::Customer, 2083),
        "whostmgrd" => (Service::Admin, 2087),
        "webmaild" => (Service::Mail, 2096),
        _ => return Err("“service” must be “cpaneld”, “whostmgrd” or “webmaild”.".into()),
    };
    if service != Service::Customer && (p.text("post_login_landing").is_some() || p.text("website").is_some()) {
        return Err("“post_login_landing” and “website” need the service “cpaneld”.".into());
    }
    let host = match p.text("preferred_domain") {
        Some(h) => {
            // An IPv6 address needs brackets in an address.
            let h = if h.parse::<std::net::Ipv6Addr>().is_ok() { format!("[{h}]") } else { h.into() };
            plain("preferred_domain", &h, ".-[]:")?;
            if !h.starts_with('[') && h.contains(['[', ']', ':']) {
                return Err("“preferred_domain” must be a host name or an address, without a port.".into());
            }
            h
        }
        None => match c.call(Op::ServerInfo)? {
            Reply::ServerInfo { hostname, .. } => hostname,
            _ => return Err(unexpected()),
        },
    };
    let mut extra = String::new();
    for name in ["app", "locale"] {
        if let Some(v) = p.text(name) {
            plain(name, v, "-_")?;
            extra += &format!("&{name}={v}");
        }
    }
    let security_token = p.text("cp_security_token").map(|t| Secret(t.trim_start_matches('/').into()));
    let user = user.to_owned();
    let op = match service {
        // The user is a mailbox, or an account for its own mailbox.
        Service::Mail => {
            session::Op::CreateMailAddress { account: None, login: user, password: None, ip: None, security_token }
        }
        _ => session::Op::CreateAddress { user, service, security_token },
    };
    let Reply::Session(session::Reply::Session { id, security_token, expires_at }) = c.call(Op::Session(op))? else {
        return Err(unexpected());
    };
    // There are no screens to link to yet, so these change nothing.
    let without_effect: Vec<&str> = ["app", "locale", "post_login_landing", "promptToken", "website"]
        .into_iter()
        .filter(|k| p.text(k).is_some())
        .collect();
    let mut reason = "Session created.".to_owned();
    if !without_effect.is_empty() {
        reason += &format!(" Without effect in this version: {}.", without_effect.join(", "));
    }
    let (id, token) = (id.0, security_token.0);
    let out = json!({
        "cp_security_token": format!("/{token}"), "expires": expires_at, "session": id,
        "service": p.text("service"), "url": format!("https://{host}:{port}/{token}/login/?session={id}{extra}"),
    });
    Ok((reason, Some(out), None))
}

/// Runs a UAPI function for an account. Everything that does not begin with
/// `prefix` is a parameter of that function.
fn call_uapi(c: &Ctx, user: &str, module: &str, function: &str, prefix: &str) -> Result<Value, Stop> {
    call_customer(c, user, module, function, prefix, panelkeel_uapi::dispatch)
}

type Dispatch = fn(
    &str,
    &str,
    &str,
    &Params,
    &dyn Fn() -> panelkeel_proto::Auth,
    &dyn panelkeel_proto::Broker,
) -> panelkeel_uapi::Response;

fn call_customer(
    c: &Ctx,
    user: &str,
    module: &str,
    function: &str,
    prefix: &str,
    dispatch: Dispatch,
) -> Result<Value, Stop> {
    // Checks the privilege and the account even if the function does not exist.
    c.call(Op::Session(session::Op::Account { user: user.into() }))?;
    // `api.version` and names like `api.filter.enable` are for API 1; UAPI's have one dot.
    let outer = |k: &str| k == "api.version" || k.starts_with("api.") && k.matches('.').count() > 1;
    let own = c.params.pairs().filter(|(k, _)| !k.starts_with(prefix) && !outer(k));
    let params = Params::new(own.map(|(k, v)| (k.to_owned(), v.to_owned())));
    match dispatch(module, function, user, &params, c.auth, c.broker) {
        panelkeel_uapi::Response::Answer(answer) => Ok(answer),
        panelkeel_uapi::Response::AccessDenied => Err(Stop::Denied),
    }
}

/// A failure of the inner function shows in `data`, not in the outer result.
/// Undocumented, but the documentation gives each its own status.
fn cpanel(c: &Ctx) -> Handled {
    let user = c.params.required("cpanel_jsonapi_user")?;
    let module = c.params.required("cpanel_jsonapi_module")?;
    let function = c.params.required("cpanel_jsonapi_func")?;
    match c.params.text("cpanel_jsonapi_apiversion") {
        Some("3") => {}
        // The documented default.
        None | Some("2") => {
            return data(call_customer(c, user, module, function, "cpanel_jsonapi_", panelkeel_uapi::api2::dispatch)?);
        }
        Some(_) => return Err("“cpanel_jsonapi_apiversion” must be 2 or 3.".into()),
    }
    let answer = call_uapi(c, user, module, function, "cpanel_jsonapi_")?;
    // The form of the data is undocumented. This is UAPI's documented one.
    data(panelkeel_uapi::wrap(module, function, answer))
}

fn uapi_cpanel(c: &Ctx) -> Handled {
    let user = c.params.required("cpanel.user")?;
    let (module, function) = (c.params.required("cpanel.module")?, c.params.required("cpanel.function")?);
    let mut answer = call_uapi(c, user, module, function, "cpanel.")?;
    if answer["metadata"]["transformed"].is_null() {
        answer["metadata"]["transformed"] = json!(0);
    }
    data(json!({ "uapi": answer }))
}
