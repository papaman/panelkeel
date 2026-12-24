//! Server functions (API 1) for feature lists.

use crate::{Ctx, Handled, Handler, Stop, data, unexpected};
use panelkeel_api::object;
use panelkeel_proto::features::*;
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("add_override_features_for_user", add_overrides),
    ("create_featurelist", create),
    ("delete_featurelist", delete),
    ("get_available_featurelists", available),
    ("get_feature_metadata", metadata),
    ("get_feature_names", names),
    ("get_featurelist_data", list_data),
    ("get_featurelists", lists),
    ("get_users_features_settings", settings_of_users),
    ("read_featurelist", read),
    ("remove_override_features_for_user", remove_overrides),
    ("update_featurelist", update),
    ("verify_user_has_feature", verify),
];

fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Features(op))? {
        AnyReply::Features(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn known(c: &Ctx) -> Result<Vec<Feature>, Stop> {
    match call(c, Op::Known)? {
        Reply::Known(f) => Ok(f),
        _ => Err(unexpected()),
    }
}

fn all_lists(c: &Ctx) -> Result<Vec<String>, Stop> {
    match call(c, Op::Lists)? {
        Reply::Names(n) => Ok(n),
        _ => Err(unexpected()),
    }
}

fn names(c: &Ctx) -> Handled {
    let rows: Vec<Value> = known(c)?.into_iter().map(|f| json!({ "id": f.id, "name": f.name })).collect();
    data(json!({ "feature": rows }))
}

fn metadata(c: &Ctx) -> Handled {
    let rows = known(c)?.into_iter().map(|f| json!({ "id": f.id, "name": f.name, "is_plugin": f.plugin as u8 }));
    data(json!({ "features": rows.collect::<Vec<_>>() }))
}

fn lists(c: &Ctx) -> Handled {
    data(json!({ "featurelists": all_lists(c)? }))
}

/// The documentation says that having none is an error here.
fn available(c: &Ctx) -> Handled {
    let all = all_lists(c)?;
    if all.is_empty() {
        return Err("You have no feature lists.".into());
    }
    data(json!({ "available_featurelists": all }))
}

fn read_list(c: &Ctx, name: &str) -> Result<(String, Settings), Stop> {
    match call(c, Op::ReadList { name: name.into() })? {
        Reply::List { name, settings } => Ok((name, settings)),
        _ => Err(unexpected()),
    }
}

fn numbers(settings: Settings) -> Value {
    object(settings.into_iter().map(|(id, on)| (id, json!(on as u8))))
}

fn read(c: &Ctx) -> Handled {
    let (name, settings) = read_list(c, c.params.required("featurelist")?)?;
    data(json!({ "featurelist": name, "features": numbers(settings) }))
}

fn list_data(c: &Ctx) -> Handled {
    let (name, settings) = read_list(c, c.params.required("featurelist")?)?;
    let disabled = read_list(c, "disabled")?.1;
    let rows: Vec<Value> = known(c)?
        .into_iter()
        .map(|f| {
            let off = name != "disabled" && disabled.get(&f.id) == Some(&false);
            json!({
                "id": f.id, "name": f.name, "value": settings.get(&f.id).copied().unwrap_or(true) as u8,
                "is_disabled": off as u8, "dependencies": [], "disabled_dependencies": [], "default_value": null,
                // These are for plugins, which do not exist yet.
                "is_standalone_experience": 0, "availability_module": "", "badge_label": "", "badge_class": "",
                "required_package_extension": "", "is_meridian_only": null, "redirect_url": "",
                "redirect_module": "", "suppress_plugin_label": 0, "only_one_rules": [],
            })
        })
        .collect();
    data(json!({ "featurelist": name, "features": rows }))
}

/// Settings from parameters that are named like features, and the names that this server does not know.
fn given(c: &Ctx) -> Result<(Settings, Vec<String>), Stop> {
    let known = known(c)?;
    let (mut settings, mut others) = (Settings::new(), Vec::new());
    let fixed = |k: &str| k == "featurelist" || k == "overwrite" || k.starts_with("api.");
    for (key, _) in c.params.pairs().filter(|(k, _)| !fixed(k)) {
        if known.iter().any(|f| f.id == key) {
            settings.insert(key.into(), c.params.flag(key)?.unwrap_or(false));
        } else {
            others.push(key.to_owned());
        }
    }
    Ok((settings, others))
}

fn unknown(others: &[String]) -> String {
    if others.is_empty() {
        return "OK".into();
    }
    format!("Saved without the features that this server does not have: {}.", others.join(", "))
}

fn write(c: &Ctx, settings: Settings, write: Write) -> Result<(String, Settings), Stop> {
    match call(c, Op::WriteList { name: c.params.required("featurelist")?.into(), settings, write })? {
        Reply::List { name, settings } => Ok((name, settings)),
        _ => Err(unexpected()),
    }
}

fn create(c: &Ctx) -> Handled {
    let (settings, others) = given(c)?;
    let how = if c.params.flag("overwrite")?.unwrap_or(false) { Write::Any } else { Write::New };
    let (name, _) = write(c, settings, how)?;
    // Undocumented what this number is for.
    let note = crate::without_effect(c.params, &["featurelistname"]);
    Ok((unknown(&others) + &note, Some(json!({ "featurelist": name })), None))
}

fn update(c: &Ctx) -> Handled {
    let (settings, others) = given(c)?;
    let (name, settings) = write(c, settings, Write::Any)?;
    let invalid: Vec<Value> = others.iter().map(|o| object([(o.clone(), json!(0))])).collect();
    let out = json!({ "featurelist": name, "invalid_features": invalid, "updated_features": numbers(settings) });
    Ok((unknown(&others), Some(out), None))
}

fn delete(c: &Ctx) -> Handled {
    match call(c, Op::DeleteList { name: c.params.required("featurelist")?.into() })? {
        Reply::Names(names) => data(json!({ "deleted_featurelist": names.first() })),
        _ => Err(unexpected()),
    }
}

fn explained(c: &Ctx, user: &str) -> Result<BTreeMap<String, Explained>, Stop> {
    match call(c, Op::Explain { user: user.into() })? {
        Reply::Explained(e) => Ok(e),
        _ => Err(unexpected()),
    }
}

fn verify(c: &Ctx) -> Handled {
    let feature = c.params.required("feature")?;
    let all = explained(c, c.params.required("user")?)?;
    // As documented, a feature that nobody knows counts as available.
    data(json!({ "has_feature": all.get(feature).is_none_or(|e| e.on) as u8, "query_feature": feature }))
}

fn settings_of_users(c: &Ctx) -> Handled {
    let users = c.params.list("user");
    if users.is_empty() {
        return Err("The “user” parameter is required.".into());
    }
    let wanted = c.params.list("feature");
    if c.params.get("feature").is_some_and(str::is_empty) {
        return Err("Give the name of a feature, or leave “feature” out.".into());
    }
    let mut rows = Vec::new();
    for user in users {
        let all = explained(c, &user)?;
        if let Some(missing) = wanted.iter().find(|w| !all.contains_key(*w)) {
            return Err(format!("This server has no feature named {missing}.").into());
        }
        for (feature, e) in all.into_iter().filter(|(f, _)| wanted.is_empty() || wanted.contains(f)) {
            rows.push(json!({
                "cpuser_setting": e.own.map(u8::from), "feature": feature, "feature_list": e.list,
                "feature_list_setting": e.in_list as u8, "user": user,
            }));
        }
    }
    data(json!({ "users_features_settings": rows }))
}

fn override_features(c: &Ctx, settings: BTreeMap<String, Option<bool>>) -> Handled {
    if settings.is_empty() {
        return Err("Name at least one feature.".into());
    }
    call(c, Op::SetOverrides { user: c.params.required("user")?.into(), settings })?;
    Ok(("OK".into(), None, None))
}

fn add_overrides(c: &Ctx) -> Handled {
    let wrong = "“features” must be a JSON object like {\"mysql\":\"1\"}.";
    let given: BTreeMap<String, Value> =
        serde_json::from_str(c.params.required("features")?).map_err(|_| wrong.to_owned())?;
    let settings =
        given.into_iter().map(|(id, v)| match v.as_str().map_or_else(|| v.to_string(), Into::into).as_str() {
            "1" | "true" => Ok((id, Some(true))),
            "0" | "false" => Ok((id, Some(false))),
            _ => Err(wrong.to_owned()),
        });
    override_features(c, settings.collect::<Result<_, _>>()?)
}

fn remove_overrides(c: &Ctx) -> Handled {
    let names: Vec<String> = serde_json::from_str(c.params.required("features")?)
        .map_err(|_| "“features” must be a JSON list like [\"mysql\"].".to_owned())?;
    override_features(c, names.into_iter().map(|n| (n, None)).collect())
}
