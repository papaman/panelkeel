//! Server functions (API 1) for account enhancements, package extensions, forced password changes, tokens,
//! the look of the customers' screens, saved preferences, and several calls at once.

use crate::{Ctx, Handled, Handler, Response, Stop, data, packages, unexpected};
use panelkeel_api::Params;
use panelkeel_proto::accounts::{Application, Brand, Letter, News, Notice, Op, Readers, Reply};
use panelkeel_proto::{Limits, Op as AnyOp, Reply as AnyReply, Secret, TokenInfo, features};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

pub const FUNCTIONS: &[(&str, Handler)] = &[
    ("_getpkgextensionform", extension_form),
    ("accesshash", access_hash),
    ("addpkgext", add_extensions),
    ("api_token_get_details", token_details),
    ("api_token_update", token_update),
    ("assign_account_enhancement", |c| {
        let (account, name) = (text(c, "account")?, text(c, "name")?);
        done(c, Op::Assign { account, name })
    }),
    ("batch", batch),
    ("create_account_enhancement", create_enhancement),
    ("delete_account_enhancement", |c| done(c, Op::RemoveEnhancement { name: text(c, "name")? })),
    ("delete_customizations", |c| {
        let path = c.params.text("path").map(Into::into);
        done(c, Op::DeleteBrand { application: application(c)?, theme: text(c, "theme")?, path })
    }),
    ("delpkgext", remove_extensions),
    ("forcepasswordchange", force_change),
    ("get_featurelists_by_package_types", feature_lists),
    ("get_homedir_roots", home_roots),
    ("get_public_contact", contact),
    ("get_scoped_userdata", |c| saved(c, Op::Saved { store: scope(c)? })),
    ("has_mycnf_for_cpuser", database_file),
    ("list_account_enhancements", enhancements),
    ("list_accounts_retention", retention),
    ("list_enhancement_limits", enhancement_limits),
    ("listlockedaccounts", locked),
    ("matchpkgs", packages::matching),
    ("modify_account_enhancement", modify_enhancement),
    ("personalization_get", read_preferences),
    ("personalization_set", write_preferences),
    ("retrieve_customizations", brand),
    ("set_enhancement_limit", set_enhancement_limit),
    ("set_public_contact", |c| {
        // An empty text takes the entry away, so it is not the same as no parameter.
        let given = |name: &str| c.params.get(name).map(Into::into);
        done(c, Op::SetPublicContact { name: given("name"), url: given("url") })
    }),
    ("set_scoped_userdata", save_scoped),
    ("unassign_account_enhancement", |c| {
        let (account, name) = (text(c, "account")?, text(c, "name")?);
        done(c, Op::Unassign { account, name })
    }),
    ("untrack_acct_id", free_number),
    ("update_customizations", save_brand),
];

/// Functions of our own.
pub const OWN: &[(&str, Handler)] = &[
    ("panelkeel_demos", |c| users(c, Op::Demos)),
    ("panelkeel_home_roots", |c| {
        let Reply::HomeRoots(all) = call(c, Op::HomeRoots)? else { return Err(unexpected()) };
        data(json!({ "roots": all }))
    }),
    ("panelkeel_move_home", |c| {
        let op = Op::Move { account: text(c, "user")?, root: text(c, "root")? };
        let Reply::Moved { home, notes } = call(c, op)? else { return Err(unexpected()) };
        data(json!({ "home": home, "notes": notes }))
    }),
    ("panelkeel_must_change_password", |c| {
        let Reply::Names(all) = call(c, Op::MustChange)? else { return Err(unexpected()) };
        data(json!({ "users": all }))
    }),
    ("panelkeel_notices", |c| notices(c, Op::Notices)),
    ("panelkeel_over_traffic", |c| users(c, Op::OverTraffic)),
    ("panelkeel_reopen_websites", |c| users(c, Op::ReopenWebsites)),
    ("panelkeel_set_demo", |c| {
        let demo = c.params.flag("demo")?.ok_or("Give “demo”, 1 or 0.")?;
        done(c, Op::SetDemo { account: text(c, "user")?, demo })
    }),
    ("panelkeel_set_notice", |c| {
        let name = text(c, "notice")?;
        let notice = Notice::ALL.into_iter().find(|n| n.name() == name).ok_or("There is no page with this name.")?;
        notices(c, Op::SetNotice { notice, text: c.params.get("text").map(Into::into) })
    }),
    ("panelkeel_set_root_password", |c| {
        let password = Secret(text(c, "password")?);
        let Reply::RootPassword { opens_panel } = call(c, Op::SetRootPassword { password })? else {
            return Err(unexpected());
        };
        data(json!({ "opens_panel": opens_panel }))
    }),
    ("panelkeel_write_to", write_to),
    ("panelkeel_news", |c| {
        let Reply::News(news) = call(c, Op::News)? else { return Err(unexpected()) };
        data(json!(news))
    }),
    ("panelkeel_package_extensions", |c| {
        let all: Vec<Value> = extensions(c)?
            .into_iter()
            .map(|(name, e)| json!({ "name": name, "label": e.label, "defaults": e.defaults }))
            .collect();
        data(json!({ "extensions": all }))
    }),
    ("panelkeel_set_news", |c| {
        let given = |name: &str| c.params.get(name).unwrap_or_default().to_owned();
        done(c, Op::SetNews(News { customers: given("customers"), resellers: given("resellers") }))
    }),
];

pub(crate) fn call(c: &Ctx, op: Op) -> Result<Reply, Stop> {
    match c.call(AnyOp::Accounts(op))? {
        AnyReply::AccountPart(r) => Ok(r),
        _ => Err(unexpected()),
    }
}

fn done(c: &Ctx, op: Op) -> Handled {
    call(c, op)?;
    Ok(("OK".into(), None, None))
}

/// An operation that answers with names of accounts.
fn users(c: &Ctx, op: Op) -> Handled {
    let Reply::Names(all) = call(c, op)? else { return Err(unexpected()) };
    data(json!({ "users": all }))
}

fn notices(c: &Ctx, op: Op) -> Handled {
    let Reply::Notices(all) = call(c, op)? else { return Err(unexpected()) };
    data(json!({ "notices": all }))
}

fn write_to(c: &Ctx) -> Handled {
    let to = match text(c, "to")?.as_str() {
        "own" => Readers::Own,
        "all" => Readers::All,
        "resellers" => Readers::Resellers,
        _ => return Err("“to” must be own, all or resellers.".into()),
    };
    let sender_name = c.params.text("sender_name").unwrap_or_default().to_owned();
    let letter =
        Letter { sender_name, sender: text(c, "sender")?, subject: text(c, "subject")?, text: text(c, "text")? };
    let send = c.params.flag("send")?.unwrap_or(false);
    let Reply::Readers(all) = call(c, Op::WriteTo { to, letter: Box::new(letter), send })? else {
        return Err(unexpected());
    };
    data(json!({ "readers": all }))
}

fn retention(c: &Ctx) -> Handled {
    let Reply::Retention { default_days, accounts: all } = call(c, Op::LogRetention)? else {
        return Err(unexpected());
    };
    let row = |a: panelkeel_proto::accounts::Retention| json!({ "user": a.user, "domain": a.domain, "retention_days": a.days, "using_default": a.days.is_none() });
    let accounts: Vec<Value> = all.into_iter().map(row).collect();
    data(json!({ "default_retention": default_days, "accounts": accounts }))
}

fn text(c: &Ctx, name: &str) -> Result<String, Stop> {
    Ok(c.params.required(name)?.to_owned())
}

/// A JSON object in a parameter.
fn json_object(c: &Ctx, name: &str) -> Result<Map<String, Value>, Stop> {
    match serde_json::from_str(c.params.required(name)?) {
        Ok(Value::Object(all)) => Ok(all),
        _ => Err(format!("“{name}” must be a JSON object.").into()),
    }
}

// ---- account enhancements ----

fn create_enhancement(c: &Ctx) -> Handled {
    let name = text(c, "name")?;
    call(c, Op::AddEnhancement { name: name.clone(), id: text(c, "id")? })?;
    data(json!({ "name": name }))
}

fn modify_enhancement(c: &Ctx) -> Handled {
    let name = text(c, "name")?;
    let id = match c.params.text("id") {
        Some(id) => id.to_owned(),
        // Documented: without a second parameter nothing changes.
        None => {
            let Reply::Enhancements(all) = call(c, Op::Enhancements)? else { return Err(unexpected()) };
            let found = all.into_iter().find(|e| e.name == name);
            found.ok_or_else(|| format!("There is no account enhancement named “{name}”."))?.id
        }
    };
    call(c, Op::ChangeEnhancement { name: name.clone(), id: id.clone() })?;
    data(json!({ "id": id, "name": name }))
}

/// Documented as one object, although there can be many. We read that as a list of such objects.
fn enhancements(c: &Ctx) -> Handled {
    let Reply::Enhancements(all) = call(c, Op::Enhancements)? else { return Err(unexpected()) };
    data(json!({ "enhancements": all }))
}

/// The form of the limits is undocumented. This is one entry for each id: a number, or `null` without a limit.
fn enhancement_limits(c: &Ctx) -> Handled {
    let Reply::Limits(all) = call(c, Op::EnhancementLimits { reseller: text(c, "account")? })? else {
        return Err(unexpected());
    };
    data(json!({ "limits": all }))
}

fn set_enhancement_limit(c: &Ctx) -> Handled {
    let limited = c.params.flag("limited")?.ok_or("The “limited” parameter is required.")?;
    let most = if limited {
        Some(c.params.required("limit")?.parse().map_err(|_| "“limit” must be a whole number.")?)
    } else {
        None
    };
    done(c, Op::SetEnhancementLimit { reseller: text(c, "account")?, id: text(c, "id")?, most })
}

/// Names one after the other in a parameter, or in several. The documentation separates neither with a character,
/// so commas and line ends count, and spaces only where the whole is not one name.
pub(crate) fn enhancement_names(c: &Ctx, given: Vec<String>) -> Result<BTreeSet<String>, Stop> {
    let Reply::Enhancements(known) = call(c, Op::Enhancements)? else { return Err(unexpected()) };
    let mut names = BTreeSet::new();
    let list = |text: &str| serde_json::from_str::<Vec<String>>(text).ok();
    for text in given {
        let parts = list(&text).unwrap_or_else(|| text.split([',', '\n']).map(|p| p.trim().to_owned()).collect());
        for part in parts.iter().filter(|p| !p.is_empty()) {
            if known.iter().any(|e| e.name == *part) {
                names.insert(part.clone());
                continue;
            }
            names.extend(part.split_whitespace().map(Into::into));
        }
    }
    Ok(names)
}

// ---- package extensions ----

pub(crate) type Extensions = BTreeMap<String, panelkeel_proto::accounts::Extension>;

pub(crate) fn extensions(c: &Ctx) -> Result<Extensions, Stop> {
    match call(c, Op::Extensions)? {
        Reply::Extensions(all) => Ok(all),
        _ => Err(unexpected()),
    }
}

/// The settings of an extension: from the parameters, else as they were, else as the extension suggests.
pub(crate) fn settings(
    p: &Params,
    extension: &panelkeel_proto::accounts::Extension,
    old: Option<&BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    let value = |key: &String, default: &String| {
        let before = old.and_then(|o| o.get(key));
        p.get(key).unwrap_or(before.unwrap_or(default)).to_owned()
    };
    extension.defaults.iter().map(|(k, d)| (k.clone(), value(k, d))).collect()
}

/// Sets the extensions of `limits` to those in `names`.
pub(crate) fn set_extensions(c: &Ctx, limits: &mut Limits, names: &str) -> Result<(), Stop> {
    let known = if names.trim().is_empty() { Extensions::new() } else { extensions(c)? };
    let old = std::mem::take(&mut limits.extensions);
    for name in names.split_whitespace() {
        let before = old.get(name);
        let settings = match known.get(name) {
            Some(extension) => settings(c.params, extension, before),
            // One that was removed from the server stays with the package until somebody takes it out.
            None => before.cloned().ok_or_else(|| format!("There is no package extension named “{name}”."))?,
        };
        limits.extensions.insert(name.into(), settings);
    }
    Ok(())
}

fn add_extensions(c: &Ctx) -> Handled {
    let names = text(c, "_PACKAGE_EXTENSIONS")?;
    packages::change(c, &text(c, "name")?, |limits| {
        let all: Vec<&str> = limits.extensions.keys().map(String::as_str).chain(names.split_whitespace()).collect();
        let all = all.join(" ");
        set_extensions(c, limits, &all)
    })
}

fn remove_extensions(c: &Ctx) -> Handled {
    let names = text(c, "_DELETE_EXTENSIONS")?;
    packages::change(c, &text(c, "name")?, |limits| {
        for name in names.split_whitespace() {
            if limits.extensions.remove(name).is_none() {
                return Err(format!("The package does not have the extension “{name}”.").into());
            }
        }
        Ok(())
    })
}

/// Documented: the source of the forms, which the caller fills in.
fn extension_form(c: &Ctx) -> Handled {
    let name = text(c, "pkg")?;
    let Some((_, package)) = packages::find(c, &name)? else {
        return Err(format!("There is no package named “{name}”.").into());
    };
    let all = extensions(c)?;
    let html: String = package.extensions.keys().filter_map(|n| all.get(n)).map(|e| e.form.as_str()).collect();
    if html.is_empty() {
        return Ok(("The package has no extension with a form.".into(), None, None));
    }
    data(json!({ "html": html }))
}

// ---- passwords and tokens ----

/// Undocumented: users with a 0 no longer have to.
fn force_change(c: &Ctx) -> Handled {
    let stop = c.params.flag("stop_on_failure")?.unwrap_or(false);
    let (mut updated, mut failed) = (Vec::new(), Vec::new());
    for (account, wanted) in json_object(c, "users_json")? {
        let must = !matches!(&wanted, Value::Null | Value::Bool(false)) && wanted != json!(0) && wanted != json!("0");
        match call(c, Op::SetMustChange { account: account.clone(), must }) {
            Ok(_) if must => updated.push(account),
            Ok(_) => {}
            Err(Stop::Message(why)) => {
                failed.push(format!("{account}: {why}"));
                if stop {
                    break;
                }
            }
            Err(denied) => return Err(denied),
        }
    }
    if failed.is_empty() {
        return data(json!({ "updated": updated }));
    }
    let others = if updated.is_empty() { String::new() } else { format!(" Done for {}.", updated.join(", ")) };
    Err(format!("{}{others}", failed.join(" ")).into())
}

fn token(info: &TokenInfo) -> Value {
    json!({
        "name": info.name, "acls": info.acls, "create_time": info.created_at, "expires_at": info.expires_at,
        "whitelist_ips": info.allowed_ips,
    })
}

fn token_update(c: &Ctx) -> Handled {
    // Documented: this word lifts the limit.
    let mut allowed_ips = c.params.list("whitelist_ip");
    allowed_ips.retain(|ip| ip != "any");
    let op = Op::UpdateToken {
        name: text(c, "token_name")?,
        new_name: c.params.text("new_name").map(Into::into),
        acls: c.params.list("acl").into_iter().collect(),
        expires_at: crate::expires_at(c)?,
        allowed_ips,
    };
    let Reply::Token(Some(info)) = call(c, op)? else { return Err(unexpected()) };
    data(token(&info))
}

/// The form of the answer is undocumented. It is that of a changed token.
fn token_details(c: &Ctx) -> Handled {
    let Reply::Token(found) = call(c, Op::FindToken { token: Secret(text(c, "token")?) })? else {
        return Err(unexpected());
    };
    match found {
        Some(info) => data(token(&info)),
        None => Err("You have no token with this value.".into()),
    }
}

/// Only a hash of each token is kept, so an old one cannot be shown again.
const HASH_TOKEN: &str = "accesshash";

/// The older way to a token with all privileges. A new one takes the place of the one before.
fn access_hash(c: &Ctx) -> Handled {
    let user = text(c, "user")?;
    let me = packages::caller(c)?;
    if user != me {
        return Err("You can only make an access hash for yourself.".into());
    }
    if c.params.flag("generate")? != Some(true) {
        return Err("An access hash is shown once, when it is made. Use “generate=1” for a new one.".into());
    }
    let AnyReply::Tokens(all) = c.call(AnyOp::ListTokens)? else { return Err(unexpected()) };
    if all.iter().any(|t| t.name == HASH_TOKEN) {
        c.call(AnyOp::RevokeTokens { names: vec![HASH_TOKEN.into()] })?;
    }
    let op =
        AnyOp::CreateToken { name: HASH_TOKEN.into(), acls: BTreeSet::new(), expires_at: None, allowed_ips: vec![] };
    let AnyReply::Token { token, .. } = c.call(op)? else { return Err(unexpected()) };
    data(json!({ "accesshash": token.0 }))
}

// ---- the look of the customers' screens ----

fn application(c: &Ctx) -> Result<Application, Stop> {
    match c.params.required("application")? {
        "cpanel" => Ok(Application::Cpanel),
        "webmail" => Ok(Application::Webmail),
        _ => Err("“application” must be “cpanel” or “webmail”.".into()),
    }
}

fn brand(c: &Ctx) -> Handled {
    let op = Op::Brand { application: application(c)?, theme: text(c, "theme")? };
    let Reply::Brand(b) = call(c, op)? else { return Err(unexpected()) };
    let mut all = json!(b);
    // Documented parts of the other theme, which this server does not have.
    let modes = json!({ "dark": "", "light": "" });
    for name in ["background", "text", "surfaceBackground", "surfaceText"] {
        all["brand"]["colors"][name] = modes.clone();
    }
    for name in ["company", "name"] {
        all["brand"][name] = json!("");
    }
    all["switch_back_theme"] = json!("");
    data(all)
}

fn save_brand(c: &Ctx) -> Handled {
    let mut given = Value::Object(json_object(c, "data")?);
    // What is not set stays not set, and callers send back what `retrieve_customizations` gave them.
    drop_empty(&mut given);
    let brand: Brand = serde_json::from_value(given)
        .map_err(|e| format!("“data” has a part that this server does not know or cannot use: {e}."))?;
    let application = application(c)?;
    call(c, Op::SetBrand { application, theme: text(c, "theme")?, brand: Box::new(brand) })?;
    let reason = match application {
        Application::Cpanel => "OK",
        // The webmail program has a look of its own.
        Application::Webmail => "The settings are saved. The webmail program of this server does not use them yet.",
    };
    Ok((reason.into(), None, None))
}

fn drop_empty(value: &mut Value) {
    if let Some(all) = value.as_object_mut() {
        all.values_mut().for_each(drop_empty);
        all.retain(|_, v| !(v.is_null() || *v == json!("") || *v == json!({})));
    }
}

fn contact(c: &Ctx) -> Handled {
    let Reply::Contact(contact) = call(c, Op::PublicContact)? else { return Err(unexpected()) };
    data(json!(contact))
}

// ---- saved preferences ----

fn scope(c: &Ctx) -> Result<String, Stop> {
    Ok(format!("scope/{}", c.params.required("scope")?))
}

fn saved(c: &Ctx, op: Op) -> Handled {
    let Reply::Saved(all) = call(c, op)? else { return Err(unexpected()) };
    data(json!(all))
}

/// Text as it is, everything else as JSON, because the documentation has only texts.
fn as_text(value: Value) -> Value {
    if value.is_string() { value } else { json!(value.to_string()) }
}

fn save_scoped(c: &Ctx) -> Handled {
    let p = c.params;
    let values = match (p.text("json"), p.text("key")) {
        (Some(_), None) if p.get("value").is_none() => json_object(c, "json")?,
        (None, Some(key)) => [(key.to_owned(), json!(p.get("value").unwrap_or_default()))].into_iter().collect(),
        _ => return Err("Give either “json”, or “key” and “value”.".into()),
    };
    let values = values.into_iter().map(|(k, v)| (k, as_text(v))).collect();
    saved(c, Op::Save { store: scope(c)?, values })
}

fn result(value: Option<&Value>) -> Value {
    json!({ "reason": "OK", "success": 1, "value": value })
}

fn read_preferences(c: &Ctx) -> Handled {
    // As a list in a JSON body, or as names one by one.
    let mut names = Vec::new();
    for given in c.params.list("names") {
        match serde_json::from_str::<Vec<String>>(&given) {
            Ok(all) => names.extend(all),
            Err(_) => names.push(given),
        }
    }
    let Reply::Saved(all) = call(c, Op::Saved { store: text(c, "store")? })? else { return Err(unexpected()) };
    let found: Map<String, Value> = names.into_iter().map(|n| (n.clone(), result(all.get(&n)))).collect();
    data(json!({ "personalization": found }))
}

fn write_preferences(c: &Ctx) -> Handled {
    let given = json_object(c, "personalization")?;
    let names: Vec<String> = given.keys().cloned().collect();
    let values = given.into_iter().map(|(k, v)| (k, as_text(v))).collect();
    let Reply::Saved(all) = call(c, Op::Save { store: text(c, "store")?, values })? else {
        return Err(unexpected());
    };
    let now: Map<String, Value> = names.into_iter().map(|n| (n.clone(), result(all.get(&n)))).collect();
    data(json!({ "personalization": now }))
}

// ---- small questions ----

fn home_roots(c: &Ctx) -> Handled {
    let Reply::HomeRoots(all) = call(c, Op::HomeRoots)? else { return Err(unexpected()) };
    data(json!({ "payload": all.iter().map(|r| json!({ "path": r.path })).collect::<Vec<_>>() }))
}

fn database_file(c: &Ctx) -> Handled {
    let Reply::Yes(yes) = call(c, Op::HasDatabaseFile { account: text(c, "user")? })? else {
        return Err(unexpected());
    };
    data(json!({ "has_mycnf_for_cpuser": yes as u8 }))
}

fn locked(c: &Ctx) -> Handled {
    let all = packages::accounts(c)?.into_iter().filter(|a| a.suspension.as_ref().is_some_and(|s| s.locked));
    data(json!({ "account": all.map(|a| a.user).collect::<Vec<_>>() }))
}

/// There is one kind of package here.
fn feature_lists(c: &Ctx) -> Handled {
    let AnyReply::Features(features::Reply::Names(all)) = c.call(AnyOp::Features(features::Op::Lists))? else {
        return Err(unexpected());
    };
    data(json!({ "package_types_feature_lists": { "standard": all, "nova": [] } }))
}

/// The group of an account has the same number as its user.
fn free_number(c: &Ctx) -> Handled {
    let p = c.params;
    let number = |name: &str| match p.text(name) {
        None => Ok(None),
        Some(n) => n.parse::<u32>().map(Some).map_err(|_| format!("“{name}” must be a whole number.")),
    };
    let numbers: BTreeSet<u32> = [number("uid")?, number("gid")?].into_iter().flatten().collect();
    if numbers.is_empty() {
        return Err("Give “uid”, “gid” or both.".into());
    }
    let on = |name: &str| p.flag(name).map(|f| f.unwrap_or(true));
    for number in numbers {
        call(
            c,
            Op::FreeNumber {
                number,
                check_exists: on("check_exists")?,
                check_files: on("check_quota")?,
                protect_system: on("protect_system")?,
            },
        )?;
    }
    Ok(("OK".into(), None, None))
}

// ---- several calls at once ----

const MOST_COMMANDS: usize = 500;

fn batch(c: &Ctx) -> Handled {
    let stop = c.params.flag("abort_on_error")?.unwrap_or(false);
    let commands = c.params.list("command");
    if commands.is_empty() {
        return Err("The “command” parameter is required.".into());
    }
    if commands.len() > MOST_COMMANDS {
        return Err(format!("One batch can have up to {MOST_COMMANDS} commands.").into());
    }
    let mut results = Vec::new();
    for command in &commands {
        let (function, query) = command.split_once('?').unwrap_or((command, ""));
        let mut answer = if function == "batch" {
            panelkeel_api::fail("batch", "A batch cannot be part of a batch.")
        } else {
            let pairs = form_urlencoded::parse(query.as_bytes());
            let params = Params::new(pairs.map(|(k, v)| (k.into_owned(), v.into_owned())));
            match crate::dispatch(function, &params, c.auth, c.broker) {
                Response::Answer(answer) => answer,
                Response::AccessDenied => return Err(Stop::Denied),
            }
        };
        let failed = answer["metadata"]["result"] != 1;
        if answer["data"].is_null() {
            answer["data"] = json!({});
        }
        results.push(answer);
        if failed && stop {
            break;
        }
    }
    data(json!({ "result": results }))
}

/// Two functions fail as a whole when one of their parts fails, and still say what each part did.
pub(crate) fn finish(function: &str, answer: &mut Value) {
    let (part, reason) = match function {
        // Documented for definitions in files that could not be read. This server has no such files.
        "list_account_enhancements" if answer["metadata"]["result"] == 1 => {
            answer["metadata"]["output"] = json!({ "warnings": [] });
            return;
        }
        "batch" => ("result", "One or more of the commands failed."),
        "massmodifyacct" => ("payload", "One or more of the accounts could not be changed."),
        _ => return,
    };
    let failed = |one: &Value| one["result"].as_u64().or(one["metadata"]["result"].as_u64()) == Some(0);
    if answer["data"][part].as_array().is_some_and(|all| all.iter().any(failed)) {
        answer["metadata"]["result"] = json!(0);
        answer["metadata"]["reason"] = json!(reason);
    }
}
