//! UAPI `ExternalAuthentication`: sign-in with other providers.

use crate::{Ctx, Handled, Handler, Stop, unexpected};
use panelkeel_proto::external::{Button, Op, PROTOCOL, Reply};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, integration, session::Service};
use serde_json::{Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("configured_modules", |c| Ok(buttons(c)?.iter().map(module).collect())),
    ("get_authn_links", links),
    ("has_external_auth_modules_configured", |c| Ok(json!(u8::from(!buttons(c)?.is_empty())))),
    ("remove_authn_link", remove),
];

/// Links in the customer's menu to other programs.
pub const INTEGRATION: &[(&str, Handler)] = &[("fetch_url", |c| {
    let op = integration::Op::Open { app: c.params.required("app")?.into(), context: None, attempt: 1 };
    match c.call(AnyOp::Integration(op)) {
        // The page without a sign-in if the program does not give another, which the broker decides. So there is only one.
        Ok(AnyReply::Integration(integration::Reply::Go(url))) => Ok(json!({ "redirect_url": url, "url": url })),
        Ok(AnyReply::Integration(integration::Reply::Wait(seconds))) => {
            Err(format!("The program is not ready. Try again in {seconds} seconds.").into())
        }
        Ok(_) => Err(unexpected()),
        Err(Stop::Denied) => {
            Err("The address signs the customer in, so only the account's owner gets it, signed in with \
                                  a browser."
                .into())
        }
        Err(e) => Err(e),
    }
})];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::External(op))? {
        AnyReply::External(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn buttons(c: &Ctx) -> Result<Vec<Button>, Stop> {
    match call(c, Op::Buttons { service: Service::Customer })? {
        Reply::Buttons(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

fn module(b: &Button) -> Value {
    json!({
        "color": b.color, "display_name": b.name, "documentation_url": b.documentation, "icon": b.icon,
        "icon_type": b.icon_type, "label": b.label, "link": b.link, "provider_name": b.provider,
        "textcolor": b.text_color,
    })
}

fn links(c: &Ctx) -> Handled {
    let Reply::Links(all) = call(c, Op::Own { user: c.user.into() })? else { return Err(unexpected()) };
    let row = |l: panelkeel_proto::external::Link| {
        json!({
            "provider_id": l.provider, "provider_protocol": PROTOCOL, "preferred_username": l.name,
            // Documented as a number, but providers have identifiers with letters, and longer ones than a number holds.
            "subject_unique_identifier": l.subject, "link_time": l.at,
        })
    };
    Ok(all.into_iter().map(row).collect())
}

fn remove(c: &Ctx) -> Handled {
    let provider = c.params.required("provider")?.into();
    let subject = c.params.required("subject_unique_identifier")?.into();
    call(c, Op::RemoveOwn { user: c.user.into(), provider, subject })?;
    Ok(json!({}))
}
