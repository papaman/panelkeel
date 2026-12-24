//! Calendars (RFC 4791), address books (RFC 6352) and the calls that make
//! them (RFC 5689).
//!
//! What others share appears among the user's own, under a name that begins
//! with its owner. So every client finds it without knowing about sharing.

use super::ical::{Component, Contacts, Filter, VCALENDAR, VCARD};
use super::xml::{self, APPLE, CALDAV, CARDDAV, CS, DAV, Many, Name, Property, Value, Wanted, property};
use super::{Result, Stop, Visit, broken, date, depth, encode_path, etag, small_body, when};
use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use panelkeel_proto::Op;
use panelkeel_proto::calendars::{Kind, Op as CalendarOp, Properties, Reply as CalendarReply, Share};
use panelkeel_proto::files::dav::{Act, Collection, Item, Reply, Why};
use panelkeel_proto::{Reply as AnyReply, files::Content};
use std::collections::{BTreeMap, BTreeSet};

/// Between the owner and the name of what is shared. New names cannot have it.
const FROM: char = '~';
/// All entries of one answer together.
const MOST_ANSWER: usize = 64 << 20;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Side {
    Calendars,
    Contacts,
}

impl Side {
    fn place(self) -> &'static str {
        match self {
            Self::Calendars => "calendars",
            Self::Contacts => "addressbooks",
        }
    }

    fn has(self, kind: Kind) -> bool {
        (kind == Kind::Addressbook) == (self == Self::Contacts)
    }

    fn mime(self) -> &'static str {
        match self {
            Self::Calendars => "text/calendar; charset=utf-8",
            Self::Contacts => "text/vcard; charset=utf-8",
        }
    }
}

/// What an address is.
#[derive(Debug, PartialEq)]
enum Place<'a> {
    Root,
    Principals,
    Principal(&'a str),
    Home(Side, &'a str),
    /// The user in the address, the name there, and the entry.
    Collection(Side, &'a str, &'a str),
    Entry(Side, &'a str, &'a str, &'a str),
}

fn place(path: &str) -> Option<Place<'_>> {
    let parts: Vec<_> = path.split('/').filter(|p| !p.is_empty()).collect();
    let side = match parts.first() {
        Some(&"calendars") => Side::Calendars,
        Some(&"addressbooks") => Side::Contacts,
        Some(&"principals") => {
            return match parts.as_slice() {
                [_] => Some(Place::Principals),
                [_, user] => Some(Place::Principal(user)),
                _ => None,
            };
        }
        None => return Some(Place::Root),
        Some(_) => return None,
    };
    match parts.as_slice() {
        [_, user] => Some(Place::Home(side, user)),
        [_, user, name] => Some(Place::Collection(side, user, name)),
        [_, user, name, entry] => Some(Place::Entry(side, user, name, entry)),
        _ => None,
    }
}

/// Whose collection it is, and its own name there.
fn owner<'a>(user: &'a str, name: &'a str) -> (&'a str, &'a str) {
    name.split_once(FROM).unwrap_or((user, name))
}

struct Mine {
    login: String,
    account: String,
    shares: Vec<Share>,
    common: bool,
}

impl Mine {
    /// Those who share something with the user.
    fn others(&self) -> BTreeSet<&str> {
        let common = self.common.then_some(self.account.as_str());
        self.shares.iter().map(|s| s.from.as_str()).chain(common).filter(|o| *o != self.login).collect()
    }

    fn may_write(&self, of: &str, name: &str) -> bool {
        let fits = |s: &&Share| s.from == of && s.collection.as_deref().is_none_or(|c| c == name);
        of == self.login || self.shares.iter().filter(fits).any(|s| !s.read_only)
    }
}

/// A collection as the user sees it.
struct Seen {
    address: String,
    of: String,
    collection: Collection,
    writable: bool,
}

const MISSING: Stop = Stop::Why(Why::Missing);

pub async fn answer(visit: &Visit<'_>, body: Body) -> Result<Response> {
    let path = visit.path.as_str();
    // Where clients begin that know only the server's name (RFC 6764).
    if path == ".well-known/caldav" || path == ".well-known/carddav" {
        return Ok((StatusCode::MOVED_PERMANENTLY, [(header::LOCATION, "/")]).into_response());
    }
    let place = place(path).ok_or(MISSING)?;
    let method = visit.parts.method.as_str();
    match (method, place) {
        ("PROPFIND", place) => find(visit, place, body).await,
        ("REPORT", Place::Collection(side, user, name)) => {
            report(visit, side, user, name, &small_body(body).await?).await
        }
        ("REPORT", _) => Err(Stop::Rule(StatusCode::FORBIDDEN, DAV, "supported-report")),
        ("GET" | "HEAD", Place::Entry(side, user, name, entry)) => {
            let (of, name) = owner(user, name);
            let mut response = visit.get(Some(of), &format!("{name}/{entry}"), Some(side.mime())).await?;
            response.headers_mut().insert(header::CONTENT_DISPOSITION, header::HeaderValue::from_static("attachment"));
            Ok(response)
        }
        ("PUT", Place::Entry(side, user, name, entry)) => {
            let seen = seen(visit, side, user, name).await?;
            let begins = if side == Side::Contacts { VCARD } else { VCALENDAR };
            visit.put(Some(&seen.of), &format!("{}/{entry}", seen.collection.path), body, Some(begins)).await
        }
        ("DELETE", Place::Entry(_, user, name, entry)) => {
            let (of, name) = owner(user, name);
            delete(visit, of, format!("{name}/{entry}")).await
        }
        ("DELETE", Place::Collection(side, user, name)) => {
            let seen = seen(visit, side, user, name).await?;
            delete(visit, &seen.of, seen.collection.path).await
        }
        ("COPY" | "MOVE", Place::Entry(side, user, name, entry)) => {
            let to = visit.destination()?;
            let Some(Place::Entry(to_side, to_user, to_name, to_entry)) = self::place(&to) else {
                return Err(Stop::Why(Why::Forbidden));
            };
            let ((of, name), (to_of, to_name)) = (owner(user, name), owner(to_user, to_name));
            if side != to_side || of != to_of {
                return Err(Stop::Why(Why::Forbidden));
            }
            let (from, to) = (format!("{name}/{entry}"), format!("{to_name}/{to_entry}"));
            let overwrite = visit.overwrite();
            let act = match method {
                "MOVE" => Act::Move { from, to, overwrite },
                _ => Act::Copy { from, to, overwrite, shallow: false },
            };
            let done = visit.ask(Some(of), act).await?;
            let status = if matches!(done, Reply::Done(true)) { StatusCode::NO_CONTENT } else { StatusCode::CREATED };
            Ok(status.into_response())
        }
        ("MKCALENDAR" | "MKCOL", Place::Collection(side, user, name)) => make(visit, side, user, name, body).await,
        ("PROPPATCH", Place::Collection(side, user, name)) => change(visit, side, user, name, body).await,
        _ => Err(StatusCode::METHOD_NOT_ALLOWED.into()),
    }
}

async fn mine(visit: &Visit<'_>) -> Result<Mine> {
    match visit.send(Op::Calendars(CalendarOp::Mine)).await?.1 {
        AnyReply::Calendars(CalendarReply::Mine { login, account, shares, common }) => {
            Ok(Mine { login, account, shares, common })
        }
        _ => Err(broken("an unexpected answer")),
    }
}

async fn delete(visit: &Visit<'_>, of: &str, path: String) -> Result<Response> {
    visit.ask(Some(of), Act::Delete { path, when: when(visit.headers()) }).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

async fn collections(visit: &Visit<'_>, mine: &Mine, of: &str) -> Result<Vec<Seen>> {
    let all = match visit.ask(Some(of), Act::Collections).await {
        Ok(Reply::Collections(all)) => all,
        // Shared a moment ago, and not any more.
        Err(Stop::Why(Why::Missing)) if of != mine.login => vec![],
        Err(stop) => return Err(stop),
        Ok(_) => return Err(broken("an unexpected answer")),
    };
    let see = |mut collection: Collection| {
        let side = if collection.properties.kind == Kind::Addressbook { Side::Contacts } else { Side::Calendars };
        let mut name = collection.path.clone();
        if of != mine.login {
            name = format!("{of}{FROM}{name}");
            // Otherwise a client shows several calendars with the same name.
            collection.properties.name = format!("{} ({of})", collection.properties.name);
        }
        Seen {
            address: encode_path(&format!("{}/{}/{name}/", side.place(), mine.login)),
            of: of.to_owned(),
            writable: mine.may_write(of, &collection.path),
            collection,
        }
    };
    Ok(all.into_iter().map(see).collect())
}

async fn seen(visit: &Visit<'_>, side: Side, user: &str, name: &str) -> Result<Seen> {
    let mine = mine(visit).await?;
    let (of, name) = owner(user, name);
    let all = collections(visit, &mine, &of.to_ascii_lowercase()).await?;
    let mut all = all.into_iter().filter(|s| s.collection.path == name && side.has(s.collection.properties.kind));
    all.next().ok_or(MISSING)
}

fn hrefs(addresses: &[String]) -> String {
    addresses.iter().map(|a| xml::href(a)).collect()
}

/// Properties that help a client to find the rest, whatever it asks about.
fn about_user(mine: &Mine) -> Vec<Property> {
    let user = |place: &str| hrefs(&[encode_path(&format!("{place}/{}/", mine.login))]);
    vec![
        property(DAV, "current-user-principal", user("principals")),
        property(CALDAV, "calendar-home-set", user("calendars")),
        property(CARDDAV, "addressbook-home-set", user("addressbooks")),
    ]
}

fn folder(name: &str, more: &str) -> Vec<Property> {
    vec![
        property(DAV, "resourcetype", format!("<D:collection/>{more}")),
        property(DAV, "displayname", xml::escape(name)),
    ]
}

fn collection_properties(mine: &Mine, seen: &Seen) -> (Vec<Property>, Vec<Property>) {
    let Collection { properties: p, version, .. } = &seen.collection;
    let book = p.kind == Kind::Addressbook;
    let mut usual = folder(&p.name, if book { "<CR:addressbook/>" } else { "<C:calendar/>" });
    usual.push(property(DAV, "getetag", xml::escape(&etag(version))));
    let mut rare = about_user(mine);
    let rights: &[&str] = match (seen.writable, seen.of == mine.login) {
        (true, true) => {
            &["read", "read-current-user-privilege-set", "write", "write-properties", "write-content", "bind", "unbind"]
        }
        (true, false) => &["read", "read-current-user-privilege-set", "write-content", "bind", "unbind"],
        _ => &["read", "read-current-user-privilege-set"],
    };
    let rights: String = rights.iter().map(|r| format!("<D:privilege><D:{r}/></D:privilege>")).collect();
    let reports: &[&str] = match book {
        true => &["CR:addressbook-query", "CR:addressbook-multiget"],
        false => &["C:calendar-query", "C:calendar-multiget"],
    };
    let reports =
        reports.iter().map(|r| format!("<D:supported-report><D:report><{r}/></D:report></D:supported-report>"));
    rare.extend([
        property(DAV, "owner", hrefs(&[encode_path(&format!("principals/{}/", seen.of))])),
        property(DAV, "current-user-privilege-set", rights),
        property(DAV, "supported-report-set", reports.collect::<String>()),
        property(CS, "getctag", xml::escape(version)),
    ]);
    if book {
        rare.push(property(CARDDAV, "addressbook-description", xml::escape(&p.description)));
        let types =
            ["3.0", "4.0"].map(|v| format!("<CR:address-data-type content-type=\"text/vcard\" version=\"{v}\"/>"));
        rare.push(property(CARDDAV, "supported-address-data", types.concat()));
    } else {
        rare.push(property(CALDAV, "calendar-description", xml::escape(&p.description)));
        let parts: &[&str] = if p.kind == Kind::Tasks { &["VTODO"] } else { &["VEVENT", "VTODO", "VJOURNAL"] };
        let parts: String = parts.iter().map(|p| format!("<C:comp name=\"{p}\"/>")).collect();
        rare.push(property(CALDAV, "supported-calendar-component-set", parts));
        let data = "<C:calendar-data content-type=\"text/calendar\" version=\"2.0\"/>";
        rare.push(property(CALDAV, "supported-calendar-data", data));
        if !p.color.is_empty() {
            rare.push(property(APPLE, "calendar-color", xml::escape(&p.color)));
        }
    }
    rare.extend(p.others.iter().filter_map(|(name, inner)| Some((Name::from_key(name)?, inner.clone()))));
    (usual, rare)
}

fn entry_properties(side: Side, item: &Item) -> Vec<Property> {
    vec![
        property(DAV, "resourcetype", ""),
        property(DAV, "getetag", xml::escape(&etag(&item.version))),
        property(DAV, "getcontenttype", side.mime()),
        property(DAV, "getcontentlength", item.entry.size.to_string()),
        property(DAV, "getlastmodified", date(item.entry.mtime)),
    ]
}

/// A name in an answer: only what a client can ask for again.
fn is_entry(item: &Item) -> bool {
    item.entry.kind == panelkeel_proto::files::Kind::File && !item.entry.name.starts_with('.')
}

async fn find(visit: &Visit<'_>, place: Place<'_>, body: Body) -> Result<Response> {
    // Some clients leave it out when they ask about one thing.
    let children = if visit.headers().contains_key("depth") { depth(visit.headers())? } else { false };
    let wanted = Wanted::read(&small_body(body).await?)?;
    let mine = mine(visit).await?;
    let me = |user: &str| user.eq_ignore_ascii_case(&mine.login);
    let mut many = Many::new();
    match place {
        Place::Root | Place::Principals => {
            many.add(&encode_path(&visit.path), &wanted, &folder(crate::PRODUCT_NAME, ""), &about_user(&mine));
        }
        Place::Principal(user) if me(user) => {
            let own = format!("principals/{}/", mine.login);
            let mut rare = about_user(&mine);
            rare.push(property(DAV, "principal-URL", hrefs(&[encode_path(&own)])));
            let mut addresses = vec![encode_path(&own)];
            if mine.login.contains('@') {
                addresses.push(format!("mailto:{}", mine.login));
            }
            rare.push(property(CALDAV, "calendar-user-address-set", hrefs(&addresses)));
            many.add(&encode_path(&own), &wanted, &folder(&mine.login, "<D:principal/>"), &rare);
        }
        Place::Home(side, user) if me(user) => {
            let own = format!("{}/{}/", side.place(), mine.login);
            let mut rare = about_user(&mine);
            rare.push(property(DAV, "owner", hrefs(&[encode_path(&format!("principals/{}/", mine.login))])));
            many.add(&encode_path(&own), &wanted, &folder(&mine.login, ""), &rare);
            if children {
                let mut all = collections(visit, &mine, &mine.login).await?;
                for other in mine.others() {
                    all.extend(collections(visit, &mine, other).await?);
                }
                for seen in all.iter().filter(|s| side.has(s.collection.properties.kind)) {
                    let (usual, rare) = collection_properties(&mine, seen);
                    many.add(&seen.address, &wanted, &usual, &rare);
                }
            }
        }
        Place::Collection(side, user, name) => {
            let seen = seen(visit, side, user, name).await?;
            let (usual, rare) = collection_properties(&mine, &seen);
            let own = format!("{}/", encode_path(&visit.path));
            many.add(&own, &wanted, &usual, &rare);
            if children {
                for item in visit.look(Some(&seen.of), &seen.collection.path, true).await?.iter().skip(1) {
                    if is_entry(item) {
                        let address = format!("{own}{}", &encode_path(&item.entry.name)[1..]);
                        many.add(&address, &wanted, &entry_properties(side, item), &[]);
                    }
                }
            }
        }
        Place::Entry(side, user, name, entry) => {
            let (of, name) = owner(user, name);
            let item = visit.find(Some(of), &format!("{name}/{entry}")).await?.ok_or(MISSING)?;
            many.add(&encode_path(&visit.path), &wanted, &entry_properties(side, &item), &[]);
        }
        _ => return Err(MISSING),
    }
    Ok(many.finish())
}

enum Question {
    Calendar(Filter),
    Contacts(Contacts),
    /// These addresses.
    These(Vec<String>),
}

async fn report(visit: &Visit<'_>, side: Side, user: &str, name: &str, body: &str) -> Result<Response> {
    let (question, wanted, limit) = {
        let document = xml::parse(body)?;
        let root = document.root_element();
        let (space, query, multiget) = match side {
            Side::Calendars => (CALDAV, "calendar-query", "calendar-multiget"),
            Side::Contacts => (CARDDAV, "addressbook-query", "addressbook-multiget"),
        };
        let question = if xml::is(root, space, query) {
            let filter = xml::child(root, space, "filter").ok_or(StatusCode::BAD_REQUEST)?;
            match side {
                Side::Calendars => Question::Calendar(Filter::read(filter)?),
                Side::Contacts => Question::Contacts(Contacts::read(filter)?),
            }
        } else if xml::is(root, space, multiget) {
            let all = root.children().filter(|n| xml::is(*n, DAV, "href")).filter_map(|n| n.text());
            Question::These(all.map(|a| a.trim().to_owned()).collect())
        } else {
            return Err(Stop::Rule(StatusCode::FORBIDDEN, DAV, "supported-report"));
        };
        // A single day of an entry that repeats is more than this server can find out.
        if root.descendants().any(|n| xml::is(n, CALDAV, "expand") || xml::is(n, CALDAV, "limit-recurrence-set")) {
            return Err(StatusCode::NOT_IMPLEMENTED.into());
        }
        let limit = xml::child(root, CARDDAV, "limit").and_then(|l| xml::child(l, CARDDAV, "nresults"));
        let limit = limit.and_then(|n| n.text()?.trim().parse::<usize>().ok()).unwrap_or(usize::MAX);
        (question, Wanted::of(root), limit)
    };
    let seen = seen(visit, side, user, name).await?;
    let own = format!("{}/", encode_path(&visit.path));
    let mut many = Many::new();
    let names: Vec<String> = match &question {
        // An answer has the address in the form that the client used.
        Question::These(addresses) => {
            let here = |address: &String| {
                let path = visit.local(address).ok()?;
                let entry = path.strip_prefix(visit.path.as_str())?.strip_prefix('/')?;
                (!entry.contains('/')).then(|| entry.to_owned())
            };
            let mut names = vec![];
            for address in addresses {
                match here(address) {
                    Some(name) => names.push(name),
                    None => many.status(address, StatusCode::NOT_FOUND),
                }
            }
            names
        }
        _ => {
            let items = visit.look(Some(&seen.of), &seen.collection.path, true).await?;
            items.into_iter().skip(1).filter(is_entry).map(|i| i.entry.name).collect()
        }
    };
    let data = match side {
        Side::Calendars => (CALDAV, "calendar-data"),
        Side::Contacts => (CARDDAV, "address-data"),
    };
    let mut found = BTreeSet::new();
    let (mut rest, mut bytes, mut count, mut all) = (names.as_slice(), 0, 0, true);
    'files: while !rest.is_empty() {
        let act = Act::ReadAll { path: seen.collection.path.clone(), names: Some(rest.to_vec()) };
        let Reply::Contents { files, cut } = visit.ask(Some(&seen.of), act).await? else {
            return Err(broken("an unexpected answer"));
        };
        let last = files.last().map(|(item, _)| item.entry.name.clone());
        for (item, Content(content)) in files {
            let text = String::from_utf8_lossy(&content);
            let fits = match &question {
                Question::Calendar(filter) => filter.fits(&Component::read(&text)),
                Question::Contacts(filter) => filter.fits(&Component::read(&text)),
                Question::These(_) => true,
            };
            let name = item.entry.name.clone();
            if fits {
                if bytes > MOST_ANSWER || count == limit {
                    all = false;
                    break 'files;
                }
                let mut usual = entry_properties(side, &item);
                if wanted.wants(data.0, data.1) {
                    bytes += text.len();
                    usual.push(property(data.0, data.1, xml::escape(&text)));
                }
                count += 1;
                many.add(&format!("{own}{}", &encode_path(&name)[1..]), &wanted, &usual, &[]);
            }
            found.insert(name);
        }
        if !cut {
            break;
        }
        // After the last one that came. If none did, the next is too large to read.
        let next = last.and_then(|l| rest.iter().rposition(|n| *n == l)).unwrap_or(0);
        rest = &rest[next + 1..];
    }
    if !all {
        many.status(&own, StatusCode::INSUFFICIENT_STORAGE);
    } else if matches!(question, Question::These(_)) {
        for name in names.iter().collect::<BTreeSet<_>>() {
            if !found.contains(name) {
                many.status(&format!("{own}{}", &encode_path(name)[1..]), StatusCode::NOT_FOUND);
            }
        }
    }
    Ok(many.finish())
}

/// Puts the changes into `p`. Returns the names of those that only this server decides.
fn apply(p: &mut Properties, changes: Vec<(Name, Option<Value>)>) -> Vec<Name> {
    let mut refused = vec![];
    for (name, value) in changes {
        let text = || value.as_ref().map(|v| v.text.trim().to_owned()).unwrap_or_default();
        match (name.space.as_str(), name.local.as_str()) {
            (DAV, "displayname") => p.name = text(),
            (CALDAV, "calendar-description") | (CARDDAV, "addressbook-description") => p.description = text(),
            (APPLE, "calendar-color") => p.color = text(),
            (DAV, _) | (CS, "getctag") => refused.push(name),
            (CALDAV | CARDDAV, local) if local.starts_with("supported-") || local.ends_with("-home-set") => {
                refused.push(name);
            }
            _ => {
                match value {
                    Some(value) => p.others.insert(name.key(), value.xml),
                    None => p.others.remove(&name.key()),
                };
            }
        }
    }
    refused
}

async fn make(visit: &Visit<'_>, side: Side, user: &str, name: &str, body: Body) -> Result<Response> {
    let body = small_body(body).await?;
    let calendar = visit.parts.method == "MKCALENDAR";
    if name.contains(FROM) || calendar && side == Side::Contacts {
        return Err(Stop::Why(Why::Forbidden));
    }
    let mut changes = if body.trim().is_empty() {
        vec![]
    } else {
        let document = xml::parse(&body)?;
        let root = document.root_element();
        let right = if calendar { xml::is(root, CALDAV, "mkcalendar") } else { xml::is(root, DAV, "mkcol") };
        if !right {
            return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE.into());
        }
        xml::changes(root)
    };
    let mut kind = if side == Side::Contacts { Kind::Addressbook } else { Kind::Calendar };
    let take = |changes: &mut Vec<(Name, Option<Value>)>, space: &str, local: &str| {
        let at = changes.iter().position(|(n, _)| *n == Name::new(space, local))?;
        changes.remove(at).1
    };
    if !calendar {
        // A folder of another kind has no place here.
        let wanted = take(&mut changes, DAV, "resourcetype").map(|v| v.xml).unwrap_or_default();
        let right = if side == Side::Contacts { "<CR:addressbook/>" } else { "<C:calendar/>" };
        if !wanted.contains(right) {
            return Err(Stop::Rule(StatusCode::FORBIDDEN, DAV, "valid-resourcetype"));
        }
    }
    if let Some(parts) = take(&mut changes, CALDAV, "supported-calendar-component-set")
        && parts.xml.contains("\"VTODO\"")
        && !parts.xml.contains("\"VEVENT\"")
    {
        kind = Kind::Tasks;
    }
    let mut properties = Properties {
        kind,
        name: name.to_owned(),
        description: String::new(),
        color: String::new(),
        others: BTreeMap::new(),
    };
    if !apply(&mut properties, changes).is_empty() {
        return Err(Stop::Why(Why::Forbidden));
    }
    let act = Act::Collection { path: name.into(), properties, new: true };
    match visit.ask(Some(user), act).await {
        Err(Stop::Why(Why::Exists)) => Err(Stop::Rule(StatusCode::FORBIDDEN, DAV, "resource-must-be-null")),
        done => done.map(|_| StatusCode::CREATED.into_response()),
    }
}

async fn change(visit: &Visit<'_>, side: Side, user: &str, name: &str, body: Body) -> Result<Response> {
    let changes = {
        let body = small_body(body).await?;
        let document = xml::parse(&body)?;
        let root = document.root_element();
        if !xml::is(root, DAV, "propertyupdate") {
            return Err(StatusCode::BAD_REQUEST.into());
        }
        xml::changes(root)
    };
    let mut names: Vec<_> = changes.iter().map(|(n, _)| n.clone()).collect();
    let seen = seen(visit, side, user, name).await?;
    let mut properties = seen.collection.properties;
    let refused = apply(&mut properties, changes);
    let mut many = Many::new();
    let own = format!("{}/", encode_path(&visit.path));
    names.retain(|n| !refused.contains(n));
    if refused.is_empty() {
        visit.ask(Some(&seen.of), Act::Collection { path: seen.collection.path, properties, new: false }).await?;
        many.changed(&own, &[(StatusCode::OK, names)]);
    } else {
        many.changed(&own, &[(StatusCode::FORBIDDEN, refused), (StatusCode::FAILED_DEPENDENCY, names)]);
    }
    Ok(many.finish())
}

#[cfg(test)]
mod tests {
    use super::*;
    use panelkeel_proto::calendars::CONTACTS;

    #[test]
    fn addresses_have_a_place() {
        assert_eq!(place(""), Some(Place::Root));
        assert_eq!(place("principals/a@b.c"), Some(Place::Principal("a@b.c")));
        assert_eq!(place("addressbooks/u/x/y.vcf"), Some(Place::Entry(Side::Contacts, "u", "x", "y.vcf")));
        for other in ["files", "calendars", "calendars/u/x/y/z", "principals/u/x"] {
            assert_eq!(place(other), None, "{other}");
        }
        assert_eq!(owner("me", "a@b.c~calendar"), ("a@b.c", "calendar"));
        assert_eq!(owner("me", "calendar"), ("me", "calendar"));
    }

    #[test]
    fn rights_follow_the_shares() {
        let share = |c: Option<&str>, read_only| Share {
            from: "a".into(),
            to: "me".into(),
            collection: c.map(Into::into),
            read_only,
        };
        let shares = vec![share(None, true), share(Some("work"), false)];
        let mine = Mine { login: "me".into(), account: "acc".into(), shares, common: true };
        assert!(mine.may_write("me", "x") && mine.may_write("a", "work"));
        assert!(!mine.may_write("a", "x") && !mine.may_write("acc", CONTACTS));
        assert_eq!(mine.others().into_iter().collect::<Vec<_>>(), ["a", "acc"]);
    }
}
