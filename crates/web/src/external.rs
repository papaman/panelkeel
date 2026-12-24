//! Sign-in with another provider: the way there, the way back, and linking an
//! identity to an account after its password. Also the documented page that
//! opens another program from a customer's menu.

use crate::pages;
use crate::site::{Opened, PICTURE_POLICY, Site, cookie, from_elsewhere, pairs, see, set_cookie, sign_in_page};
use axum::{
    body::Bytes,
    http::{HeaderValue, Method, StatusCode, header, request::Parts},
    response::{Html, IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use panelkeel_api::Params;
use panelkeel_proto::external::{Button, Op, Proven, RETURN, Reply};
use panelkeel_proto::{
    Auth, Failure, Op as AnyOp, Reply as AnyReply, Secret, integration,
    session::{self, Service},
};
use std::net::IpAddr;

/// Ties the way back to the browser that went. Only that page gets it.
const ATTEMPT: &str = "__Secure-panelkeel_attempt";
/// As long as the broker waits.
const PATIENCE: u32 = 600;

/// `Lax`, because the provider's site sends the browser here.
fn attempt_cookie(provider: &str, value: &str, seconds: u32) -> String {
    format!("{ATTEMPT}={value}; Path=/{RETURN}/{provider}; Secure; HttpOnly; SameSite=Lax; Max-Age={seconds}")
}

/// The identifiers of providers, so that nothing else gets into a cookie or a page.
fn is_provider(id: &str) -> bool {
    let good = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-._".contains(&b);
    (1..=64).contains(&id.len()) && id.bytes().all(good)
}

fn add_cookie(mut response: Response, cookie: &str) -> Response {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    response
}

/// The host name that the browser used, without the port. HTTP/2 has it in the address instead of a header.
fn host(parts: &Parts) -> String {
    let header = parts.headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let place = parts.uri.authority().map(|a| a.as_str()).or(header).unwrap_or_default();
    place.split(':').next().unwrap_or_default().to_owned()
}

fn query(parts: &Parts) -> Params {
    Params::new(pairs(parts.uri.query().unwrap_or_default().as_bytes()))
}

impl Site {
    fn ask(&self, auth: Auth, op: Op) -> Result<Reply, Failure> {
        match self.call(auth, AnyOp::External(op))? {
            AnyReply::External(reply) => Ok(reply),
            _ => Err(Failure::AccessDenied),
        }
    }

    /// Nothing if the panel cannot say: a password works without them.
    fn buttons(&self, ip: IpAddr) -> Vec<Button> {
        match self.ask(Auth::Nobody { ip }, Op::Buttons { service: self.service }) {
            Ok(Reply::Buttons(all)) => all,
            _ => vec![],
        }
    }

    pub fn sign_in_form(&self, status: StatusCode, problem: Option<&str>, ip: IpAddr) -> Response {
        (status, Html(pages::sign_in(self.service, problem, &self.buttons(ip), self.follows(ip).autocomplete)))
            .into_response()
    }

    /// The colours, which the policy for pages allows only in a file.
    pub fn button_style(&self, ip: IpAddr) -> Response {
        ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], pages::button_style(&self.buttons(ip))).into_response()
    }

    pub fn button_icon(&self, id: &str, ip: IpAddr) -> Response {
        let button = self.buttons(ip).into_iter().find(|b| b.provider == id && !b.icon.is_empty());
        match button.and_then(|b| Some((STANDARD.decode(b.icon).ok()?, b.icon_type))) {
            Some((content, kind)) => picture(&kind, content),
            None => self.error(StatusCode::NOT_FOUND, "message.missing"),
        }
    }

    /// The documented address that a button leads to.
    pub fn to_provider(&self, parts: &Parts, id: &str, ip: IpAddr) -> Response {
        if !is_provider(id) {
            return self.error(StatusCode::NOT_FOUND, "message.missing");
        }
        let connect = query(parts).get("connect") == Some("1");
        let begin = Op::Begin { provider: id.into(), service: self.service, host: host(parts), connect };
        match self.ask(Auth::Nobody { ip }, begin) {
            Ok(Reply::Begun { attempt, address }) => see(address, Some(attempt_cookie(id, &attempt.0, PATIENCE))),
            Ok(Reply::Elsewhere(address)) => see(address, None),
            Err(Failure::Rejected(why)) => self.not_signed_in(&why),
            _ => self.error(StatusCode::NOT_FOUND, "message.missing"),
        }
    }

    fn not_signed_in(&self, why: &str) -> Response {
        (StatusCode::FORBIDDEN, Html(pages::refusal(self.service, "external.failed", why))).into_response()
    }

    /// The documented address that the provider sends people back to, and the forms of what follows.
    pub fn back_from_provider(&self, parts: &Parts, body: &Bytes, id: &str, ip: IpAddr) -> Response {
        if !is_provider(id) {
            return self.error(StatusCode::NOT_FOUND, "message.missing");
        }
        let expired = || self.error(StatusCode::FORBIDDEN, "external.expired");
        let Some(attempt) = cookie(&parts.headers, ATTEMPT).map(Secret) else { return expired() };
        if parts.method == Method::POST {
            // Another site could otherwise finish somebody's sign-in with an account of its choice.
            if from_elsewhere(&parts.headers) {
                return self.error(StatusCode::FORBIDDEN, "message.elsewhere");
            }
            return self.after_provider(&Params::new(pairs(body)), id, attempt, ip);
        }
        let sent = query(parts);
        let secret = |name: &str| sent.text(name).map(|t| Secret(t.into()));
        let (Some(state), Some(code)) = (secret("state"), secret("code")) else {
            // Its own text is not shown: anybody can write such an address.
            return self.error(StatusCode::FORBIDDEN, "external.declined");
        };
        let finish = Op::Finish {
            provider: id.into(),
            service: self.service,
            attempt: attempt.clone(),
            state,
            code,
            issuer: sent.text("iss").map(Into::into),
        };
        match self.ask(Auth::Nobody { ip }, finish) {
            Ok(Reply::Finished { logins, connect: false, .. }) if logins.len() == 1 => {
                self.enter(id, attempt, &logins[0], ip)
            }
            Ok(Reply::Finished { logins, connect: false, provider, name }) if !logins.is_empty() => {
                Html(pages::choose_login(self.service, id, &provider, &name, &logins)).into_response()
            }
            Ok(Reply::Finished { provider, name, .. }) => {
                Html(pages::connect(self.service, id, &provider, Some(&name), None, self.follows(ip).autocomplete))
                    .into_response()
            }
            Err(Failure::Rejected(why)) => self.not_signed_in(&why),
            _ => expired(),
        }
    }

    fn enter(&self, id: &str, attempt: Secret, login: &str, ip: IpAddr) -> Response {
        let auth = Auth::External(Proven { attempt, login: login.into(), service: self.service, ip });
        let response = match self.open(auth, "") {
            Opened::Done(response) => response,
            Opened::NeedsCode(ticket) => Html(pages::code(self.service, &ticket, None, "/login/")).into_response(),
            Opened::Refused | Opened::Again => self.error(StatusCode::FORBIDDEN, "external.expired"),
        };
        add_cookie(response, &attempt_cookie(id, "", 0))
    }

    fn after_provider(&self, form: &Params, id: &str, attempt: Secret, ip: IpAddr) -> Response {
        if let Some(login) = form.text("login") {
            return self.enter(id, attempt, login, ip);
        }
        // Linking needs the password of the account, and its code if it has one.
        let here = format!("/{RETURN}/{id}");
        let ticket = form.text("ticket");
        let auth = match ticket {
            Some(ticket) => {
                let code = form.get("code").unwrap_or_default().chars().filter(|c| !c.is_whitespace()).collect();
                Auth::Code { ticket: ticket.into(), code, service: self.service, ip }
            }
            None => self.password(form, ip),
        };
        let again = |problem: &str| {
            let buttons = self.buttons(ip);
            let name = buttons.iter().find(|b| b.provider == id).map_or(id, |b| &b.name);
            let page = pages::connect(self.service, id, name, None, Some(problem), self.follows(ip).autocomplete);
            (StatusCode::FORBIDDEN, Html(page)).into_response()
        };
        let (session, token) = match self.call(auth, AnyOp::Session(session::Op::SignIn)) {
            Ok(AnyReply::Session(session::Reply::Session { id, security_token, .. })) => (id.0, security_token.0),
            Ok(AnyReply::Session(session::Reply::NeedsCode { ticket })) => {
                return Html(pages::code(self.service, &ticket.0, None, &here)).into_response();
            }
            Err(Failure::Rejected(_)) if ticket.is_some() => {
                let page = pages::code(self.service, ticket.unwrap_or_default(), Some("signin.wrongcode"), &here);
                return (StatusCode::FORBIDDEN, Html(page)).into_response();
            }
            _ => return again(if ticket.is_some() { "signin.expired" } else { "signin.problem" }),
        };
        let own = Auth::Session { id: session.clone(), security_token: token.clone(), service: self.service, ip };
        match self.ask(own.clone(), Op::Connect { attempt }) {
            Ok(_) => {
                let screen = if self.service == Service::Customer { "connected-sign-ins" } else { "" };
                let response = see(format!("/{token}/{screen}"), Some(set_cookie(&token, &session, "")));
                add_cookie(response, &attempt_cookie(id, "", 0))
            }
            Err(failure) => {
                // Nobody asked for a session without the link, so none stays open.
                let _ = self.call(own, AnyOp::Session(session::Op::SignOut));
                match failure {
                    Failure::Rejected(why) => self.not_signed_in(&why),
                    _ => self.error(StatusCode::FORBIDDEN, "external.expired"),
                }
            }
        }
    }

    /// The documented page that opens another program and signs the customer in there.
    pub fn integration(&self, parts: &Parts, token: &str, ip: IpAddr) -> Response {
        let Some(auth) = self.session(&parts.headers, token, ip) else { return sign_in_page() };
        let query = query(parts);
        let app = query.text("app").unwrap_or_default().to_owned();
        let context = query.text("context").map(str::to_owned);
        let attempt = query.text("attempt").and_then(|a| a.parse().ok()).unwrap_or(1);
        let open = integration::Op::Open { app: app.clone(), context: context.clone(), attempt };
        match self.call(auth, AnyOp::Integration(open)) {
            Ok(AnyReply::Integration(integration::Reply::Go(address))) => see(address, None),
            Ok(AnyReply::Integration(integration::Reply::Wait(seconds))) => {
                let mut next = form_urlencoded::Serializer::new(String::new());
                next.append_pair("app", &app).append_pair("attempt", &attempt.saturating_add(1).to_string());
                if let Some(context) = context {
                    next.append_pair("context", &context);
                }
                // The serializer leaves only characters that a header may have.
                let refresh = format!("{seconds}; url=?{}", next.finish());
                ([(header::REFRESH, refresh)], Html(pages::waiting(self.service))).into_response()
            }
            Ok(_) | Err(Failure::AccessDenied) => sign_in_page(),
            Err(Failure::Rejected(why)) => {
                let page = pages::refusal(self.service, "external.notopened", &why);
                (StatusCode::SERVICE_UNAVAILABLE, Html(page)).into_response()
            }
            Err(_) => self.error(StatusCode::NOT_FOUND, "message.missing"),
        }
    }

    pub fn integration_icon(&self, parts: &Parts, token: &str, ip: IpAddr, app: &str) -> Response {
        let Some(auth) = self.session(&parts.headers, token, ip) else { return sign_in_page() };
        match self.call(auth, AnyOp::Integration(integration::Op::Icon { app: app.into() })) {
            Ok(AnyReply::Integration(integration::Reply::Icon(text))) => {
                picture("image/png", STANDARD.decode(text).unwrap_or_default())
            }
            _ => self.error(StatusCode::NOT_FOUND, "message.missing"),
        }
    }
}

fn picture(kind: &str, content: Vec<u8>) -> Response {
    // The broker lets other kinds through nowhere. This makes sure of it.
    let known = ["image/png", "image/jpeg", "image/gif", "image/svg+xml", "image/webp"];
    let kind = known.into_iter().find(|k| *k == kind).unwrap_or("application/octet-stream");
    let headers = [(header::CONTENT_TYPE, kind), (header::CONTENT_SECURITY_POLICY, PICTURE_POLICY)];
    (headers, content).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_identifiers_get_into_cookies() {
        for bad in ["", "..;x", "a b", "A", "a/b", "é", "a\r\nb"] {
            assert!(!is_provider(bad), "{bad:?}");
        }
        assert!(is_provider("google") && is_provider("a.b-c_1"));
        let cookie = attempt_cookie("google", "s", 5);
        assert!(cookie.contains("Path=/openid_connect_callback/google; Secure; HttpOnly; SameSite=Lax"));
    }

    #[test]
    fn the_host_has_no_port() {
        let of = |request: axum::http::request::Builder| host(&request.body(()).unwrap().into_parts().0);
        let request = axum::http::Request::builder;
        assert_eq!(of(request()), "");
        assert_eq!(of(request().uri("/x").header("host", "server.example:2083")), "server.example");
        assert_eq!(of(request().uri("https://server.example:2083/x")), "server.example");
    }
}
