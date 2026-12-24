//! The XML of WebDAV: what clients ask for, and answers with many parts.

use axum::body::Body;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::Response;
use std::fmt::Write;

pub const DAV: &str = "DAV:";
pub const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
pub const CARDDAV: &str = "urn:ietf:params:xml:ns:carddav";
/// Names that every calendar program uses, and that no standard has.
pub const CS: &str = "http://calendarserver.org/ns/";
pub const APPLE: &str = "http://apple.com/ns/ical/";

const PREFIXES: [(&str, &str); 5] = [("D", DAV), ("C", CALDAV), ("CR", CARDDAV), ("CS", CS), ("A", APPLE)];

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Name {
    pub space: String,
    pub local: String,
}

impl Name {
    pub fn new(space: &str, local: &str) -> Self {
        Self { space: space.into(), local: local.into() }
    }

    fn of(node: roxmltree::Node<'_, '_>) -> Self {
        let tag = node.tag_name();
        Self::new(tag.namespace().unwrap_or_default(), tag.name())
    }

    /// As one word, for storing.
    pub fn key(&self) -> String {
        format!("{{{}}}{}", self.space, self.local)
    }

    pub fn from_key(key: &str) -> Option<Self> {
        let (space, local) = key.strip_prefix('{')?.rsplit_once('}')?;
        Some(Self::new(space, local))
    }

    fn write(&self, to: &mut String, inner: Option<&str>) {
        self.write_with(to, "", inner);
    }

    fn write_with(&self, to: &mut String, attributes: &str, inner: Option<&str>) {
        let known = PREFIXES.iter().find(|(_, space)| *space == self.space);
        let (tag, declared) = match known {
            Some((prefix, _)) => (format!("{prefix}:{}", self.local), String::new()),
            None if self.space.is_empty() => (self.local.clone(), String::new()),
            None => (format!("X:{}", self.local), format!(" xmlns:X=\"{}\"", escape(&self.space))),
        };
        let _ = match inner.filter(|i| !i.is_empty()) {
            Some(inner) => write!(to, "<{tag}{declared}{attributes}>{inner}</{tag}>"),
            None => write!(to, "<{tag}{declared}{attributes}/>"),
        };
    }
}

/// Text for between tags and in attributes. Characters that XML cannot have go away.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\r' => out.push_str("&#13;"),
            '\n' | '\t' => out.push(c),
            c if c < ' ' || matches!(c, '\u{fffe}' | '\u{ffff}') => {}
            c => out.push(c),
        }
    }
    out
}

/// An address in the form of an element.
pub fn href(address: &str) -> String {
    format!("<D:href>{}</D:href>", escape(address))
}

/// What is in an element, so that it means the same in another document.
pub fn inside(node: roxmltree::Node<'_, '_>) -> String {
    let mut out = String::new();
    for child in node.children() {
        if child.is_element() {
            // Those with a prefix are rare, and mean something only here.
            let attributes = child.attributes().filter(|a| a.namespace().is_none());
            let attributes: String = attributes.map(|a| format!(" {}=\"{}\"", a.name(), escape(a.value()))).collect();
            Name::of(child).write_with(&mut out, &attributes, Some(&inside(child)));
        } else if let Some(text) = child.text().filter(|_| child.is_text()) {
            out.push_str(&escape(text));
        }
    }
    out
}

/// A document without a DTD, which could make a small request use much memory.
pub fn parse(text: &str) -> Result<roxmltree::Document<'_>, StatusCode> {
    let options = roxmltree::ParsingOptions { allow_dtd: false, nodes_limit: 100_000, ..Default::default() };
    let document = roxmltree::Document::parse_with_options(text, options).map_err(|_| StatusCode::BAD_REQUEST)?;
    // Our own walks go down as deep as the document does.
    let deep = |n: roxmltree::Node<'_, '_>| n.ancestors().nth(64).is_some();
    // A prefix without a namespace is wrong, and this parser does not say so.
    let empty = |n: roxmltree::Node<'_, '_>| n.namespaces().any(|s| s.name().is_some() && s.uri().is_empty());
    if document.descendants().any(|n| deep(n) || empty(n)) { Err(StatusCode::BAD_REQUEST) } else { Ok(document) }
}

pub fn is(node: roxmltree::Node<'_, '_>, space: &str, local: &str) -> bool {
    node.is_element() && node.tag_name().name() == local && node.tag_name().namespace() == Some(space)
}

pub fn child<'a, 'b>(node: roxmltree::Node<'a, 'b>, space: &str, local: &str) -> Option<roxmltree::Node<'a, 'b>> {
    node.children().find(|n| is(*n, space, local))
}

/// The properties that a client wants to know.
#[derive(Debug, PartialEq)]
pub enum Wanted {
    /// Those that everything has, and these.
    All(Vec<Name>),
    Names,
    These(Vec<Name>),
}

impl Wanted {
    fn list(node: roxmltree::Node<'_, '_>) -> Vec<Name> {
        node.children().filter(roxmltree::Node::is_element).map(Name::of).collect()
    }

    /// From the element around `prop`. Nothing there means everything.
    pub fn of(root: roxmltree::Node<'_, '_>) -> Self {
        if let Some(prop) = child(root, DAV, "prop") {
            Self::These(Self::list(prop))
        } else if child(root, DAV, "propname").is_some() {
            Self::Names
        } else {
            Self::All(child(root, DAV, "include").map(Self::list).unwrap_or_default())
        }
    }

    /// From the body of PROPFIND.
    pub fn read(body: &str) -> Result<Self, StatusCode> {
        if body.trim().is_empty() {
            return Ok(Self::All(vec![]));
        }
        let document = parse(body)?;
        let root = document.root_element();
        if is(root, DAV, "propfind") { Ok(Self::of(root)) } else { Err(StatusCode::BAD_REQUEST) }
    }

    pub fn wants(&self, space: &str, local: &str) -> bool {
        matches!(self, Self::These(names) if names.iter().any(|n| n.space == space && n.local == local))
    }
}

/// A property of something, and the XML in it.
pub type Property = (Name, String);

pub fn property(space: &str, local: &str, inner: impl Into<String>) -> Property {
    (Name::new(space, local), inner.into())
}

/// An answer with a part for each thing.
pub struct Many(String);

impl Many {
    pub fn new() -> Self {
        let mut text = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus");
        for (prefix, space) in PREFIXES {
            let _ = write!(text, " xmlns:{prefix}=\"{space}\"");
        }
        text.push('>');
        Self(text)
    }

    /// `rare` are those that a client gets only by their names.
    pub fn add(&mut self, address: &str, wanted: &Wanted, usual: &[Property], rare: &[Property]) {
        let find = |n: &Name| usual.iter().chain(rare).find(|(name, _)| name == n);
        let (mut good, mut missing) = (String::new(), String::new());
        match wanted {
            Wanted::Names => usual.iter().chain(rare).for_each(|(name, _)| name.write(&mut good, None)),
            Wanted::All(more) => {
                usual.iter().for_each(|(name, inner)| name.write(&mut good, Some(inner)));
                let more = more.iter().filter(|m| !usual.iter().any(|(n, _)| n == *m));
                more.filter_map(find).for_each(|(name, inner)| name.write(&mut good, Some(inner)));
            }
            Wanted::These(names) => {
                for name in names {
                    match find(name) {
                        Some((name, inner)) => name.write(&mut good, Some(inner)),
                        None => name.write(&mut missing, None),
                    }
                }
            }
        }
        let _ = write!(self.0, "<D:response>{}", href(address));
        // One part is required, even without anything in it.
        if !good.is_empty() || missing.is_empty() {
            self.part(&good, StatusCode::OK);
        }
        if !missing.is_empty() {
            self.part(&missing, StatusCode::NOT_FOUND);
        }
        self.0.push_str("</D:response>");
    }

    fn part(&mut self, properties: &str, status: StatusCode) {
        let line = status_line(status);
        let _ = write!(self.0, "<D:propstat><D:prop>{properties}</D:prop><D:status>{line}</D:status></D:propstat>");
    }

    /// Which properties were changed, and which were not.
    pub fn changed(&mut self, address: &str, parts: &[(StatusCode, Vec<Name>)]) {
        let _ = write!(self.0, "<D:response>{}", href(address));
        for (status, names) in parts.iter().filter(|(_, names)| !names.is_empty()) {
            let mut text = String::new();
            names.iter().for_each(|n| n.write(&mut text, None));
            self.part(&text, *status);
        }
        self.0.push_str("</D:response>");
    }

    /// Something of which there is nothing more to say.
    pub fn status(&mut self, address: &str, status: StatusCode) {
        let line = status_line(status);
        let _ = write!(self.0, "<D:response>{}<D:status>{line}</D:status></D:response>", href(address));
    }

    pub fn finish(mut self) -> Response {
        self.0.push_str("</D:multistatus>");
        answer(StatusCode::MULTI_STATUS, self.0)
    }
}

fn status_line(status: StatusCode) -> String {
    format!("HTTP/1.1 {} {}", status.as_u16(), status.canonical_reason().unwrap_or_default())
}

pub fn answer(status: StatusCode, text: String) -> Response {
    let mut response = Response::new(Body::from(text));
    *response.status_mut() = status;
    let kind = HeaderValue::from_static("application/xml; charset=utf-8");
    response.headers_mut().insert(header::CONTENT_TYPE, kind);
    response
}

/// A refusal that says which rule of the standard was broken.
pub fn broken(status: StatusCode, space: &str, rule: &str) -> Response {
    let mut inner = String::new();
    Name::new(space, rule).write(&mut inner, None);
    let spaces: String = PREFIXES.iter().map(|(p, s)| format!(" xmlns:{p}=\"{s}\"")).collect();
    answer(status, format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:error{spaces}>{inner}</D:error>"))
}

/// What a property should become: the XML in it, and only its text.
#[derive(Debug, PartialEq)]
pub struct Value {
    pub xml: String,
    pub text: String,
}

/// The changes that PROPPATCH and the like ask for, in their order. Nothing removes a property.
pub fn changes(root: roxmltree::Node<'_, '_>) -> Vec<(Name, Option<Value>)> {
    let text = |n: roxmltree::Node<'_, '_>| n.descendants().filter(|d| d.is_text()).filter_map(|d| d.text()).collect();
    let mut all = vec![];
    for part in root.children() {
        let set = is(part, DAV, "set");
        if !set && !is(part, DAV, "remove") {
            continue;
        }
        let properties = part.children().filter(|n| is(*n, DAV, "prop")).flat_map(|p| p.children());
        for node in properties.filter(roxmltree::Node::is_element) {
            all.push((Name::of(node), set.then(|| Value { xml: inside(node), text: text(node) })));
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_are_read_and_bombs_are_not() {
        assert_eq!(Wanted::read(" "), Ok(Wanted::All(vec![])));
        let text = r#"<a:propfind xmlns:a="DAV:"><a:prop><a:getetag/><b xmlns="x:y"/></a:prop></a:propfind>"#;
        let these = vec![Name::new(DAV, "getetag"), Name::new("x:y", "b")];
        assert_eq!(Wanted::read(text), Ok(Wanted::These(these)));
        let bomb = r#"<!DOCTYPE a [<!ENTITY b "bbbb">]><propfind xmlns="DAV:"><prop>&b;</prop></propfind>"#;
        for bad in ["<", "<x/>", bomb, &format!("{}{}", "<a>".repeat(5000), "</a>".repeat(5000))] {
            assert_eq!(Wanted::read(bad), Err(StatusCode::BAD_REQUEST));
        }
    }

    #[test]
    fn a_stored_property_keeps_its_meaning() {
        let text = r#"<D:propertyupdate xmlns:D="DAV:" xmlns:q="urn:q"><D:set><D:prop><q:a>x &lt; y<q:b c="1"/>
            </q:a></D:prop></D:set><D:remove><D:prop><q:d/></D:prop></D:remove></D:propertyupdate>"#;
        let document = parse(text).unwrap();
        let all = changes(document.root_element());
        assert_eq!(all[1], (Name::new("urn:q", "d"), None));
        let (name, Some(Value { xml: inner, .. })) = &all[0] else { panic!() };
        let mut again = String::new();
        name.write(&mut again, Some(inner));
        let document = parse(&again).unwrap();
        let root = document.root_element();
        assert!(is(root, "urn:q", "a") && root.text() == Some("x < y"));
        let b = child(root, "urn:q", "b").unwrap();
        assert_eq!(b.attribute("c"), Some("1"));
        assert_eq!(Name::from_key(&name.key()), Some(name.clone()));
    }

    #[test]
    fn text_cannot_leave_its_element() {
        let mut many = Many::new();
        let evil = "</D:href><D:x>\u{1}";
        many.add(evil, &Wanted::Names, &[], &[]);
        assert!(!many.0.contains("<D:x>") && parse(&format!("{}</D:multistatus>", many.0)).is_ok());
    }
}
