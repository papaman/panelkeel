//! Server functions (API 1) for the settings of the web server. No function for
//! them is documented, only screens, so all of these are the panel's own.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_proto::Secret;
use panelkeel_proto::webserver::{Every, Kind, Op, Place, Reply, Rotation, SETTINGS};
use serde_json::{Value, json};

pub const OWN: &[(&str, Handler)] = &[
    ("panelkeel_set_index_names", set_index),
    ("panelkeel_set_log_rotation", set_rotation),
    ("panelkeel_set_web_server", set),
    ("panelkeel_set_web_server_text", set_text),
    ("panelkeel_web_server", show),
    ("panelkeel_web_server_texts", texts),
];

const EVERY: [(&str, Every); 3] = [("day", Every::Day), ("week", Every::Week), ("month", Every::Month)];
const PLACES: [(&str, Place); 3] = [
    ("pre_main", Place::PreMain),
    ("pre_virtualhost", Place::PreVirtualhost),
    ("post_virtualhost", Place::PostVirtualhost),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(panelkeel_proto::Op::WebServer(op))? {
        panelkeel_proto::Reply::WebServer(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Handled {
    call(c, op).map(|_| ("OK".into(), None, None))
}

/// What a word stands for, or which words there are.
fn one_of<T: Copy>(name: &str, value: &str, all: &[(&str, T)]) -> Result<T, Stop> {
    all.iter().find(|(word, _)| *word == value).map(|(_, t)| *t).ok_or_else(|| {
        let words: Vec<&str> = all.iter().map(|(word, _)| *word).collect();
        format!("“{name}” must be one of: {}.", words.join(", ")).into()
    })
}

fn show(c: &Ctx) -> Handled {
    let Reply::State { values, index, rotation } = call(c, Op::Show)? else { return Err(unexpected()) };
    let row = |s: &panelkeel_proto::webserver::Setting| -> Value {
        let (choices, least, most, step) = match s.kind {
            Kind::Choice(all) => (all, 0, 0, 0),
            Kind::Number(least, most, step) => (&[][..], least, most, step),
            Kind::Ciphers => (&[][..], 0, 0, 0),
        };
        json!({
            "name": s.name, "value": values.get(s.name).map_or("", String::as_str), "default": s.default,
            "choices": choices, "least": least, "most": most, "step": step,
        })
    };
    let every = EVERY.iter().find(|(_, e)| *e == rotation.every).map_or("", |(word, _)| word);
    data(json!({
        "settings": SETTINGS.iter().map(row).collect::<Vec<_>>(),
        "index": index,
        "rotation": { "every": every, "keep": rotation.keep, "megabytes": rotation.megabytes.unwrap_or(0) },
    }))
}

/// Each setting under its own name. An empty value takes the choice back.
fn set(c: &Ctx) -> Handled {
    let value = |s: &panelkeel_proto::webserver::Setting| {
        // Without `text`, which takes an empty value for a missing one.
        let given = c.params.get(s.name)?;
        Some((s.name.to_owned(), Some(given.trim().to_owned()).filter(|v| !v.is_empty())))
    };
    done(c, Op::Set { values: SETTINGS.iter().filter_map(value).collect() })
}

fn set_index(c: &Ctx) -> Handled {
    done(c, Op::SetIndex { names: c.params.list("name") })
}

fn set_rotation(c: &Ctx) -> Handled {
    let p = c.params;
    let number = |name: &str, text: &str| {
        text.parse::<u32>().map_err(|_| Stop::from(format!("“{name}” must be a whole number.")))
    };
    let megabytes = p.text("megabytes").map(|t| number("megabytes", t)).transpose()?.filter(|m| *m > 0);
    let keep = number("keep", p.required("keep")?)?;
    done(
        c,
        Op::SetRotation {
            rotation: Rotation { every: one_of("every", p.required("every")?, &EVERY)?, keep, megabytes },
        },
    )
}

fn texts(c: &Ctx) -> Handled {
    let Reply::Texts(all) = call(c, Op::Texts)? else { return Err(unexpected()) };
    let text = |place: &Place| all.get(place).map(|t| t.0.clone()).unwrap_or_default();
    data(
        PLACES
            .iter()
            .map(|(word, place)| (word.to_string(), json!(text(place))))
            .collect::<serde_json::Map<_, _>>()
            .into(),
    )
}

fn set_text(c: &Ctx) -> Handled {
    let place = one_of("place", c.params.required("place")?, &PLACES)?;
    let Some(text) = c.params.get("text") else {
        return Err("“text” is missing. An empty one removes the text.".into());
    };
    done(c, Op::SetText { place, text: Secret(text.into()) })
}
