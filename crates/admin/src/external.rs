//! Server functions (API 1) for sign-in with other providers.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::external::{Button, Change, Client, Door, Op, PROTOCOL, Provider, Reply, service, service_name};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply, Secret, session::Service};
use serde_json::{Map, Value, json};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("disable_authentication_provider", |c| enable(c, false)),
    ("disable_failing_authentication_providers", check),
    ("enable_authentication_provider", |c| enable(c, true)),
    ("get_available_authentication_providers", available),
    ("get_provider_client_configurations", client),
    ("get_provider_configuration_fields", fields),
    ("get_provider_display_configurations", displays),
    ("get_users_authn_linked_accounts", links),
    ("link_user_authn_provider", link),
    ("set_provider_client_configurations", set_client),
    ("set_provider_display_configurations", set_display),
    ("unlink_user_authn_provider", unlink),
    ("panelkeel_add_authentication_provider", add),
    ("panelkeel_authentication_providers", list),
    ("panelkeel_remove_authentication_provider", remove),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::External(op))? {
        AnyReply::External(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Handled {
    c.done(AnyOp::External(op), "OK")
}

fn text(c: &Ctx, name: &str) -> Result<String, Stop> {
    Ok(c.params.required(name)?.into())
}

fn which(c: &Ctx) -> Result<Service, Stop> {
    let name = c.params.required("service_name")?;
    service(name).ok_or_else(|| "“service_name” must be cpaneld, whostmgrd, or webmaild.".into())
}

fn providers(c: &Ctx) -> Result<Vec<Provider>, Stop> {
    let Reply::Providers(all) = call(c, Op::Providers)? else { return Err(unexpected()) };
    Ok(all)
}

fn provider(c: &Ctx) -> Result<Provider, Stop> {
    let id = c.params.required("provider_id")?;
    let found = providers(c)?.into_iter().find(|p| p.id == id);
    found.ok_or_else(|| "There is no provider with this ID.".into())
}

fn door(p: &Provider, service: Service) -> Result<&Door, Stop> {
    p.doors.iter().find(|d| d.service == service).ok_or_else(unexpected)
}

/// What the documentation has for each button.
pub fn look(b: &Button) -> Map<String, Value> {
    let all = [
        ("color", &b.color),
        ("display_name", &b.name),
        ("documentation_url", &b.documentation),
        ("icon", &b.icon),
        ("icon_type", &b.icon_type),
        ("label", &b.label),
        ("link", &b.link),
        ("provider_name", &b.provider),
        ("textcolor", &b.text_color),
    ];
    all.into_iter().map(|(name, value)| (name.into(), json!(value))).collect()
}

fn available(c: &Ctx) -> Handled {
    let mut rows = vec![];
    for p in providers(c)? {
        // Undocumented: which button stands for all three. It is the customers'.
        let mut row = look(&door(&p, Service::Customer)?.button);
        row.remove("link");
        row.insert("id".into(), json!(p.id));
        row.insert("configured".into(), json!(p.doors.iter().any(|d| d.client.is_some()) as u8));
        for d in &p.doors {
            let name = service_name(d.service);
            // Documented without the “d” for this one.
            let on = if d.service == Service::Admin { "whostmgr" } else { name };
            row.insert(format!("{on}_enabled"), json!(d.enabled as u8));
            row.insert(format!("{name}_link"), json!(d.button.link));
        }
        rows.push(row);
    }
    data(json!({ "providers": rows }))
}

fn client(c: &Ctx) -> Handled {
    let (service, p) = (which(c)?, provider(c)?);
    let client = door(&p, service)?.client.as_ref();
    data(json!({ "client_configurations": {
        "client_id": client.map_or("", |c| &c.id),
        "client_secret": client.map_or("", |c| &c.secret.0),
        "redirect_uris": p.returns,
    } }))
}

fn fields(c: &Ctx) -> Handled {
    let (service, p) = (which(c)?, provider(c)?);
    let client = door(&p, service)?.client.as_ref();
    let field = |order: u8, id: &str, label: &str, about: &str, value: &str| json!({ "display_order": order, "field_id": id, "label": label, "description": about, "value": value });
    data(json!({ "configuration_fields": [
        field(0, "client_id", "Client ID", "The name that the provider gave to this server.", client.map_or("", |c| &c.id)),
        field(1, "client_secret", "Client secret", "The password that belongs to the client ID.",
            client.map_or("", |c| &c.secret.0)),
    ] }))
}

fn displays(c: &Ctx) -> Handled {
    let rows = provider(c)?.doors.into_iter().map(|d| {
        let mut row = look(&d.button);
        row.insert("service".into(), json!(service_name(d.service)));
        row
    });
    data(json!({ "configurations": rows.collect::<Vec<_>>() }))
}

/// The JSON object in “configurations”. The error must not repeat it: it can hold a secret.
fn configurations(c: &Ctx, known: &[&str]) -> Result<Map<String, Value>, Stop> {
    let sent: Map<String, Value> = serde_json::from_str(c.params.required("configurations")?)
        .map_err(|_| "“configurations” must be a JSON object.")?;
    if let Some(other) = sent.keys().find(|k| !known.contains(&k.as_str())) {
        let known = known.join(", ");
        return Err(format!("“configurations” cannot have “{}”. It can have: {known}.", other.escape_debug()).into());
    }
    if let Some((name, _)) = sent.iter().find(|(_, v)| !v.is_string()) {
        return Err(format!("“{name}” must be a text.").into());
    }
    Ok(sent)
}

fn set_client(c: &Ctx) -> Handled {
    let mut sent = configurations(c, &["client_id", "client_secret"])?;
    let mut take = |name: &str| match sent.remove(name) {
        Some(Value::String(text)) if !text.is_empty() => Ok(text),
        _ => Err(Stop::from(format!("“configurations” needs “{name}”."))),
    };
    let client = Client { id: take("client_id")?, secret: Secret(take("client_secret")?) };
    done(c, Op::SetClient { provider: text(c, "provider_id")?, service: which(c)?, client })
}

fn set_display(c: &Ctx) -> Handled {
    let mut sent = configurations(c, &["color", "display_name", "icon", "icon_type", "label", "textcolor"])?;
    if sent.is_empty() {
        return Err("“configurations” has nothing to change.".into());
    }
    let mut take = |name: &str| sent.remove(name).and_then(|v| v.as_str().map(str::to_owned));
    let display = Change {
        color: take("color"),
        text_color: take("textcolor"),
        name: take("display_name"),
        label: take("label"),
        icon: take("icon"),
        icon_type: take("icon_type"),
    };
    done(c, Op::SetDisplay { provider: text(c, "provider_id")?, service: which(c)?, display })
}

fn enable(c: &Ctx, on: bool) -> Handled {
    done(c, Op::Enable { provider: text(c, "provider_id")?, service: which(c)?, on })
}

fn check(c: &Ctx) -> Handled {
    let Reply::Checked(all) = call(c, Op::Check)? else { return Err(unexpected()) };
    let rows = all.into_iter().map(|p| {
        let stays = p.left_on.iter().map(|(s, why)| json!({ "service_name": service_name(*s), "failure": why }));
        json!({
            "provider_name": p.name,
            // Undocumented. The ID, because names can be the same.
            "provider_namespace": p.id,
            "provider_failure": p.problem,
            "disabled_services": p.disabled.iter().map(|s| service_name(*s)).collect::<Vec<_>>(),
            "failures_to_disable": stays.collect::<Vec<_>>(),
        })
    });
    data(json!({ "payload": rows.collect::<Vec<_>>() }))
}

fn links(c: &Ctx) -> Handled {
    let Reply::Links(all) = call(c, Op::Links)? else { return Err(unexpected()) };
    let rows = all.into_iter().map(|l| {
        json!({
            "username": l.login, "provider_id": l.provider, "provider_protocol": PROTOCOL,
            "subject_unique_identifier": l.subject, "preferred_username": l.name, "link_time": l.at,
        })
    });
    data(json!({ "username_linked_accounts": rows.collect::<Vec<_>>() }))
}

fn link(c: &Ctx) -> Handled {
    done(
        c,
        Op::Link {
            login: text(c, "username")?,
            provider: text(c, "provider_id")?,
            subject: text(c, "subject_unique_identifier")?,
            name: text(c, "preferred_username")?,
        },
    )
}

fn unlink(c: &Ctx) -> Handled {
    let (login, provider) = (text(c, "username")?, text(c, "provider_id")?);
    done(c, Op::Unlink { login, provider, subject: text(c, "subject_unique_identifier")? })
}

/// For the screen: what the published functions do not tell, and no secret.
fn list(c: &Ctx) -> Handled {
    let rows = providers(c)?.into_iter().map(|p| {
        let doors = p.doors.iter().map(|d| {
            json!({
                "service": service_name(d.service), "enabled": d.enabled as u8,
                "client_id": d.client.as_ref().map(|c| &c.id), "look": look(&d.button),
            })
        });
        json!({
            "id": p.id, "name": p.name, "issuer": p.issuer, "built_in": p.built_in as u8,
            "redirect_uris": p.returns, "services": doors.collect::<Vec<_>>(),
        })
    });
    data(json!({ "providers": rows.collect::<Vec<_>>() }))
}

fn add(c: &Ctx) -> Handled {
    done(c, Op::Add { id: text(c, "provider_id")?, name: text(c, "name")?, issuer: text(c, "issuer")? })
}

fn remove(c: &Ctx) -> Handled {
    done(c, Op::Remove { id: text(c, "provider_id")? })
}
