//! The look of the customers' screens, the contact and the news that they see.
//! Root and each reseller have their own. Accounts of a reseller who set
//! nothing see those of root.

use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};

/// The documented limit for a picture is 133,336 characters of base64.
const MOST_PICTURE: usize = 133_336;
const THEME: &str = "jupiter";
const OTHER_THEME: &str = "meridian";
const MOST_NEWS: usize = 20_000;

fn color(name: &str, value: &str) -> Result<(), Failure> {
    let digits = value.strip_prefix('#').unwrap_or_default();
    if value.is_empty() || digits.len() == 6 && digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(());
    }
    reject(format!("The {name} color must look like #1a2b3c."))
}

fn address(name: &str, value: &str) -> Result<(), Failure> {
    let good = ["https://", "http://"].iter().any(|s| value.strip_prefix(s).is_some_and(|r| !r.is_empty()))
        && value.len() <= 2048
        && value.bytes().all(|b| b.is_ascii_graphic() && !b"\"'<>\\`".contains(&b));
    if value.is_empty() || good { Ok(()) } else { reject(format!("The {name} address must begin with https://.")) }
}

fn picture(name: &str, value: &str) -> Result<Vec<u8>, Failure> {
    if value.len() > MOST_PICTURE {
        return reject(format!("The {name} is too large. It can have about 100 kB."));
    }
    STANDARD.decode(value).map_err(|_| Failure::Rejected(format!("The {name} is not valid base64.")))
}

/// What the name of the first element says. Browsers show the picture only as a picture, so scripts in it never run.
fn is_svg(bytes: &[u8]) -> bool {
    let Ok(mut text) = std::str::from_utf8(bytes) else { return false };
    text = text.trim_start_matches('\u{feff}').trim_start();
    loop {
        let end = if text.starts_with("<!--") {
            "-->"
        } else if text.starts_with("<?") || text.starts_with("<!DOCTYPE") {
            ">"
        } else {
            return text.strip_prefix("<svg").is_some_and(|r| r.starts_with([' ', '>', '\n', '\t', '\r']));
        };
        let Some((_, rest)) = text.split_once(end) else { return false };
        text = rest.trim_start();
    }
}

/// The type of a small picture for the browser's tab.
fn is_favicon(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\x89PNG\r\n\x1a\n") || bytes.starts_with(&[0, 0, 1, 0]) || is_svg(bytes)
}

fn check(brand: &Brand) -> Result<(), Failure> {
    let (colors, logo) = (&brand.brand.colors, &brand.brand.logo);
    color("accent", &colors.accent)?;
    color("link", &colors.link)?;
    color("primary", &colors.primary)?;
    address("documentation", &brand.documentation.url)?;
    address("help", &brand.help.url)?;
    validate::line("description of the logo", &logo.description, 250).map_err(Failure::Rejected)?;
    for value in [&logo.for_dark_background, &logo.for_light_background].into_iter().filter(|v| !v.is_empty()) {
        if !is_svg(&picture("logo", value)?) {
            return reject("The logo must be an SVG picture.");
        }
    }
    if !brand.brand.favicon.is_empty() && !is_favicon(&picture("icon for the browser's tab", &brand.brand.favicon)?) {
        return reject("The icon for the browser's tab must be a PNG, ICO or SVG picture.");
    }
    Ok(())
}

/// Takes one value or one group of values away, such as `brand.logo.description`.
fn without(brand: &Brand, path: &str) -> Result<Brand, Failure> {
    let missing = || Failure::Rejected(format!("There is no setting “{}”.", path.escape_debug()));
    let json = |r: serde_json::Result<Value>| r.map_err(|e| Failure::Rejected(e.to_string()));
    let mut all = json(serde_json::to_value(brand))?;
    let nothing = json(serde_json::to_value(Brand::default()))?;
    // `$` is the whole in the notation that the documentation names.
    let path = path.strip_prefix("$.").unwrap_or(path);
    let pointer = format!("/{}", path.replace('.', "/"));
    let empty = nothing.pointer(&pointer).ok_or_else(missing)?;
    *all.pointer_mut(&pointer).ok_or_else(missing)? = empty.clone();
    serde_json::from_value(all).map_err(|e| Failure::Rejected(e.to_string()))
}

/// The second theme belongs to a plugin that does not exist here. Reading and deleting still work, as documented.
fn check_theme(theme: &str) -> Result<bool, Failure> {
    match theme {
        THEME => Ok(true),
        OTHER_THEME => Ok(false),
        _ => reject("There is no theme with this name."),
    }
}

/// Whoever changes this changes what customers see. Undocumented which privilege it takes.
const STYLES: &str = "manage-styles";

pub(super) fn run<S: system::System>(p: &mut Inner<S>, caller: &Caller, op: Op) -> Result<Reply, Failure> {
    let me = caller.user.clone();
    let part = &p.store.state.account_part;
    match op {
        Op::Brand { application, theme } => {
            caller.need(STYLES)?;
            let ours = check_theme(&theme)?;
            let brand = part.brands.get(&me).and_then(|b| b.get(&application)).filter(|_| ours).cloned();
            Ok(Reply::Brand(Box::new(brand.unwrap_or_default())))
        }
        Op::SetBrand { application, theme, brand } => {
            caller.need(STYLES)?;
            if !check_theme(&theme)? {
                return reject("The plugin for this theme is not installed, so nothing can be saved for it.");
            }
            check(&brand)?;
            p.save(|s| drop(s.account_part.brands.entry(me).or_default().insert(application, *brand)))?;
            Ok(Reply::Done)
        }
        Op::DeleteBrand { application, theme, path } => {
            caller.need(STYLES)?;
            let ours = check_theme(&theme)?;
            let old = part.brands.get(&me).and_then(|b| b.get(&application)).filter(|_| ours).cloned();
            let left = match (&path, old) {
                (None, _) => None,
                (Some(path), old) => Some(without(&old.unwrap_or_default(), path)?),
            };
            if ours {
                p.save(|s| {
                    let mine = s.account_part.brands.entry(me).or_default();
                    match left.filter(|b| *b != Brand::default()) {
                        Some(left) => drop(mine.insert(application, left)),
                        None => drop(mine.remove(&application)),
                    }
                    s.account_part.brands.retain(|_, b| !b.is_empty());
                })?;
            }
            Ok(Reply::Done)
        }
        Op::BrandFor { account } => {
            if me != account {
                caller.may_use(&account)?;
            }
            let owner = p.account(&account)?.owner.clone();
            let from = [owner.as_str(), "root"];
            let brand = from.iter().find_map(|o| part.brands.get(*o)?.get(&Application::Cpanel));
            let contact = from.iter().find_map(|o| part.contacts.get(*o));
            let news = from.iter().filter_map(|o| part.news.get(*o)).map(|n| &n.customers).find(|n| !n.is_empty());
            Ok(Reply::Shown(Box::new(Shown {
                brand: brand.cloned().unwrap_or_default(),
                contact: contact.cloned().unwrap_or_default(),
                news: news.cloned().unwrap_or_default(),
                demo: part.demos.contains(&account),
                must_change: caller.member.is_none()
                    && part.must_change.contains(&account)
                    && session::by_password(p, caller),
            })))
        }
        // Everyone who signs in to server management can read their own, as documented.
        Op::PublicContact => Ok(Reply::Contact(part.contacts.get(&me).cloned().unwrap_or_default())),
        Op::SetPublicContact { name, url } => {
            caller.need("public-contact")?;
            let old = part.contacts.get(&me).cloned().unwrap_or_default();
            let new = Contact { name: name.unwrap_or(old.name), url: url.unwrap_or(old.url) };
            validate::line("name", &new.name, 250).map_err(Failure::Rejected)?;
            address("contact", &new.url)?;
            p.save(|s| {
                s.account_part.contacts.insert(me, new);
                s.account_part.contacts.retain(|_, c| *c != Contact::default());
            })?;
            // Those pages show it.
            notices::write(p, &caller.user).map_err(internal("write the pages with the contact"))?;
            Ok(Reply::Done)
        }
        Op::News => {
            let mut mine = part.news.get(&me).cloned().unwrap_or_default();
            if !caller.has("news") {
                mine.customers.clear();
            }
            // Resellers read what root wrote for them.
            mine.resellers = part.news.get("root").map(|n| n.resellers.clone()).unwrap_or_default();
            Ok(Reply::News(mine))
        }
        Op::SetNews(news) => {
            caller.need("news")?;
            if news.resellers != part.news.get("root").map(|n| n.resellers.clone()).unwrap_or_default() {
                caller.need("all")?;
            }
            let odd = |t: &str| t.len() > MOST_NEWS || t.chars().any(|c| c.is_control() && c != '\n' && c != '\t');
            if odd(&news.customers) || odd(&news.resellers) {
                return reject(format!("The news can have up to {MOST_NEWS} characters of plain text."));
            }
            p.save(|s| {
                let all = &mut s.account_part.news;
                if caller.is_administrator() {
                    all.entry("root".into()).or_default().resellers = news.resellers;
                }
                all.entry(me.clone()).or_default().customers = news.customers.clone();
                all.retain(|_, n| *n != News::default());
            })?;
            p.system.write_news(&me, &news.customers).map_err(internal("write the news"))?;
            Ok(Reply::Done)
        }
        _ => Err(Failure::AccessDenied),
    }
}
