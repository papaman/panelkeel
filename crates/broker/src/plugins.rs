//! Plugins: programs of the server's owner with pages of their own in the
//! panel, and the entries for them in the menus.
//!
//! Only root installs a plugin or registers an application. Their files must
//! belong to root, and a page for a customer runs as that customer.

mod apps;
mod pages;

pub use apps::{Fake, System};

use crate::{Caller, Failure, Inner, Panel, features, integration, people, reject, store, system, validate};
use panelkeel_proto::plugins::{Application, Entry, Group, Icon, Installed, Item, Link, Op, Reply, service_name};
use panelkeel_proto::{Auth, Outcome, Reply as AnyReply, session::Service};
use serde::{Deserialize, Serialize};

/// The groups that the documentation offers to plugins, in the order of the menu.
pub(crate) const GROUPS: [&str; 9] =
    ["email", "files", "databases", "domains", "metrics", "security", "software", "advanced", "preferences"];
const MOST_ITEMS: usize = 500;
const LONGEST_ICON: usize = 64 * 1024;

/// This part of the state file.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    items: Vec<Installed>,
}

impl State {
    /// The ID and the name of each feature that a plugin asks to have in feature lists.
    pub(crate) fn features(&self) -> impl Iterator<Item = (&str, &str)> {
        links(&self.items).filter(|l| l.listed).map(|l| (l.feature.as_str(), l.name.as_str()))
    }
}

fn links(items: &[Installed]) -> impl Iterator<Item = &Link> {
    items.iter().filter_map(|i| match &i.item {
        Item::Link(l) => Some(l),
        Item::Group(_) => None,
    })
}

/// Documented for IDs and features.
pub(crate) fn is_id(text: &str) -> bool {
    (1..=100).contains(&text.len()) && text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn is_link(uri: &str) -> bool {
    let web = ["https://", "http://"].iter().find_map(|s| uri.strip_prefix(s));
    match web {
        Some(rest) => {
            uri.len() <= 1000 && !rest.is_empty() && !uri.contains(|c: char| c.is_control() || c.is_whitespace())
        }
        None => apps::is_path(uri.split('?').next().unwrap_or(uri)) && !uri.contains(char::is_control),
    }
}

/// Whether the caller's account has one of these features, and a team user a role for it.
/// What no list mentions is open, as documented.
fn has_feature(state: &store::State, caller: &Caller, features: &[String]) -> bool {
    features.iter().any(|f| {
        f == "any" && caller.member.as_ref().is_none_or(people::Member::may_run_programs)
            || features::opens(state, caller, f)
    })
}

/// Whether the account may open this file of a theme, by the links that lead to it. Undocumented: a
/// link's feature also counts for the other files in its folder, unless they have links of their own.
fn may_open(state: &store::State, caller: &Caller, file: &str) -> bool {
    let path = |l: &Link| l.uri.split('?').next().unwrap_or_default().trim_matches('/').to_owned();
    let all: Vec<(String, &Link)> = links(&state.plugins.items).map(|l| (path(l), l)).collect();
    let inside = |link: &str| link.rsplit_once('/').is_some_and(|(folder, _)| file.starts_with(&format!("{folder}/")));
    let mut found: Vec<&Link> = all.iter().filter(|(p, _)| p == file).map(|(_, l)| *l).collect();
    if found.is_empty() {
        found = all.iter().filter(|(p, _)| inside(p)).map(|(_, l)| *l).collect();
    }
    found.is_empty() && caller.member.is_none()
        || found.iter().any(|l| has_feature(state, caller, std::slice::from_ref(&l.feature)))
}

fn has_any(caller: &Caller, acls: &[String]) -> bool {
    acls.iter().any(|a| a == "any" || caller.has(a))
}

impl<S: system::System> Panel<S> {
    /// Beside the lock, because these read files and run programs.
    pub(crate) fn plugin_operation(&self, caller: Caller, auth: &Auth, op: Op) -> Outcome {
        match op {
            Op::Menu | Op::Icon { .. } | Op::Page(_) => {
                // A token or a password alone opens no page: those belong to a browser that signed in.
                let Auth::Session { service, security_token, ip, .. } = auth else {
                    return Err(Failure::AccessDenied);
                };
                // Webmail has no plugins, and a mailbox is not an account.
                if *service == Service::Mail {
                    return Err(Failure::AccessDenied);
                }
                match op {
                    Op::Menu => {
                        let apps = if *service == Service::Admin { apps::all(&self.lock().system) } else { vec![] };
                        Ok(Reply::Menu(self.menu(&caller, *service, &apps)))
                    }
                    Op::Icon { id } => self.icon(&id),
                    Op::Page(page) => {
                        let visit = pages::Visit { caller: &caller, service: *service, security_token, ip: *ip };
                        self.plugin_page(&visit, *page).map(Reply::Page)
                    }
                    _ => Err(Failure::AccessDenied),
                }
            }
            op => {
                caller.need("all")?;
                match op {
                    Op::Items => Ok(Reply::Items(self.lock().store.state.plugins.items.clone())),
                    Op::Install { theme, items } => self.install(&theme, items),
                    Op::Uninstall { theme, groups, links } => self.uninstall(&theme, &groups, &links),
                    Op::Applications => Ok(Reply::Applications(apps::all(&self.lock().system))),
                    Op::Register { file, text } => {
                        apps::register(&mut self.lock().system, &file, &text).map(Reply::Changed)
                    }
                    Op::Unregister { name } => {
                        apps::unregister(&mut self.lock().system, &name).map(|_| Reply::Changed(vec![]))
                    }
                    _ => Err(Failure::AccessDenied),
                }
            }
        }
        .map(AnyReply::Plugins)
    }

    fn menu(&self, caller: &Caller, service: Service, apps: &[Application]) -> Vec<Entry> {
        match service {
            Service::Admin => apps.iter().filter_map(|a| server_entry(caller, a)).collect(),
            Service::Customer => {
                let inner = self.lock();
                let Ok(account) = inner.account(&caller.user) else { return vec![] };
                let (state, theme) = (&inner.store.state, &account.limits.theme);
                let mut all = customer_entries(state, theme, caller);
                all.extend(integration::entries(state, theme, caller));
                all
            }
            Service::Mail => vec![],
        }
    }

    fn icon(&self, id: &str) -> Result<Reply, Failure> {
        let inner = self.lock();
        let icon = inner.store.state.plugins.items.iter().find_map(|i| match &i.item {
            Item::Link(l) if l.id == id => l.icon.clone(),
            _ => None,
        });
        icon.map(Reply::Icon).ok_or_else(|| Failure::Rejected("There is no such picture.".into()))
    }

    fn install(&self, theme: &str, new: Vec<Item>) -> Result<Reply, Failure> {
        if !apps::is_name(theme) {
            return reject("The name of the theme is not valid.");
        }
        if new.is_empty() {
            return reject("The plugin has no groups and no links.");
        }
        let mut inner = self.lock();
        let mut items = inner.store.state.plugins.items.clone();
        for item in &new {
            check(item)?;
        }
        // What has the same ID is an older version of the same thing.
        items.retain(|i| i.theme != theme || !new.iter().any(|n| same(n, &i.item)));
        items.extend(new.into_iter().map(|item| Installed { theme: theme.into(), item }));
        if items.len() > MOST_ITEMS {
            return reject("There are too many plugins on this server.");
        }
        if let Some((link, group)) = lonely(&items, theme) {
            return reject(format!("There is no group “{group}” for the link “{link}”."));
        }
        save(&mut inner, items)?;
        Ok(Reply::Changed(vec![]))
    }

    fn uninstall(&self, theme: &str, groups: &[String], links: &[String]) -> Result<Reply, Failure> {
        let mut inner = self.lock();
        let mut items = inner.store.state.plugins.items.clone();
        let before = items.len();
        items.retain(|i| i.theme != theme || !matches!(&i.item, Item::Link(l) if links.contains(&l.id)));
        let mut notes = vec![];
        let left = items.clone();
        items.retain(|i| {
            let Item::Group(g) = &i.item else { return true };
            if i.theme != theme || !groups.contains(&g.id) {
                return true;
            }
            let used = left.iter().any(|l| l.theme == theme && matches!(&l.item, Item::Link(l) if l.group == g.id));
            if used {
                notes.push(format!("the group “{}” stays, because another plugin has links in it", g.id));
            }
            used
        });
        if items.len() == before {
            return reject("Nothing of this plugin is installed for this theme.");
        }
        save(&mut inner, items)?;
        Ok(Reply::Changed(notes))
    }
}

fn save<S: system::System>(p: &mut Inner<S>, items: Vec<Installed>) -> Result<(), Failure> {
    p.save(|s| s.plugins.items = items).map(|_| ())
}

fn same(a: &Item, b: &Item) -> bool {
    match (a, b) {
        (Item::Group(a), Item::Group(b)) => a.id == b.id,
        (Item::Link(a), Item::Link(b)) => a.id == b.id,
        _ => false,
    }
}

/// A link without its group.
fn lonely<'a>(items: &'a [Installed], theme: &str) -> Option<(&'a str, &'a str)> {
    let here = || items.iter().filter(|i| i.theme == theme).map(|i| &i.item);
    here().find_map(|i| match i {
        Item::Link(l)
            if !GROUPS.contains(&l.group.as_str())
                && !here().any(|g| matches!(g, Item::Group(g) if g.id == l.group)) =>
        {
            Some((l.id.as_str(), l.group.as_str()))
        }
        _ => None,
    })
}

fn check(item: &Item) -> Result<(), Failure> {
    let line = |what: &str, text: &str, most| validate::line(what, text, most).map_err(Failure::Rejected);
    let id = |what: &str, text: &str| {
        if is_id(text) {
            return Ok(());
        }
        reject(format!("The {what} “{}” may have letters, digits, “-” and “_” only.", text.escape_debug()))
    };
    match item {
        Item::Group(Group { id: own, name, .. }) => {
            id("ID", own)?;
            if GROUPS.contains(&own.as_str()) {
                return reject(format!("The group “{own}” belongs to the panel."));
            }
            line("name", name, 100)?;
        }
        Item::Link(l) => {
            id("ID", &l.id)?;
            id("group", &l.group)?;
            id("feature", &l.feature)?;
            // The screens take it for the right to do everything.
            if l.feature == "all" {
                return reject("A feature cannot be named “all”.");
            }
            line("name", &l.name, 100)?;
            line("description", &l.description, 1000)?;
            if !is_link(&l.uri) {
                return reject(format!("The address of “{}” must be a web address or a path in the theme.", l.id));
            }
            if l.target.as_ref().is_some_and(|t| !apps::is_target(t)) {
                return reject(format!("The target of “{}” is not valid.", l.id));
            }
            if let Some(Icon { kind, content }) = &l.icon {
                if !["image/svg+xml", "image/png"].contains(&kind.as_str()) {
                    return reject("An icon must be an SVG or a PNG picture.");
                }
                if content.0.len() > LONGEST_ICON {
                    return reject(format!("The icon of “{}” is larger than 64 KiB.", l.id));
                }
            }
        }
    }
    Ok(())
}

fn customer_entries(state: &store::State, theme: &str, caller: &Caller) -> Vec<Entry> {
    let here = || state.plugins.items.iter().filter(|i| i.theme == theme).map(|i| &i.item);
    let group = |id: &str| {
        here().find_map(|i| match i {
            Item::Group(g) if g.id == id => Some(g),
            _ => None,
        })
    };
    let mut links: Vec<&Link> = here()
        .filter_map(|i| match i {
            Item::Link(l) if has_feature(state, caller, std::slice::from_ref(&l.feature)) => Some(l),
            _ => None,
        })
        .collect();
    links.sort_by_key(|l| {
        let place = GROUPS.iter().position(|g| *g == l.group);
        (place.is_none(), place, group(&l.group).map(|g| (g.order, g.id.clone())), l.order)
    });
    let entry = |l: &Link| Entry {
        group: l.group.clone(),
        group_name: group(&l.group).map(|g| g.name.clone()),
        name: l.name.clone(),
        about: if l.description == l.name { String::new() } else { l.description.clone() },
        words: l.id.replace(['_', '-'], " "),
        address: if l.uri.contains("://") { l.uri.clone() } else { format!("frontend/{theme}/{}", l.uri) },
        icon: l.icon.as_ref().map(|_| format!("plugin-icon/{}", l.id)),
        target: l.target.clone(),
    };
    links.into_iter().map(entry).collect()
}

fn server_entry(caller: &Caller, app: &Application) -> Option<Entry> {
    let address = app.entry_url.clone()?;
    if !app.services.iter().any(|s| s == service_name(Service::Admin)) || !has_any(caller, &app.acls) {
        return None;
    }
    Some(Entry {
        group: "plugins".into(),
        group_name: None,
        name: app.display_name.clone().unwrap_or_else(|| app.name.clone()),
        about: String::new(),
        words: format!("{} {}", app.name, app.search_text.as_deref().unwrap_or_default()),
        address,
        icon: app.icon.as_ref().map(|i| format!("addon_plugins/{i}")),
        // Documented.
        target: app.target.clone().or(Some("_blank".into())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access::Reach;
    use crate::{FakeSystem, session::How, store::Store};
    use panelkeel_proto::{Op as AnyOp, Request};

    fn group(id: &str, order: i64) -> Item {
        Item::Group(Group { id: id.into(), name: format!("Group {id}"), order })
    }

    fn link(id: &str, group: &str, order: i64) -> Link {
        Link {
            id: id.into(),
            name: format!("Link {id}"),
            order,
            group: group.into(),
            uri: format!("{id}/index.live.php"),
            target: None,
            description: "About it".into(),
            feature: id.into(),
            listed: true,
            icon: None,
        }
    }

    fn panel() -> (Panel<FakeSystem>, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
        (Panel::new(store, FakeSystem::default()), dir)
    }

    fn root(p: &Panel<FakeSystem>, op: Op) -> Result<Reply, Failure> {
        match p.handle(Request { auth: Auth::LocalRoot, op: AnyOp::Plugins(op) }, true)? {
            AnyReply::Plugins(r) => Ok(r),
            other => panic!("{other:?}"),
        }
    }

    fn install(p: &Panel<FakeSystem>, items: Vec<Item>) -> Result<Reply, Failure> {
        root(p, Op::Install { theme: "jupiter".into(), items })
    }

    fn entries(p: &Panel<FakeSystem>) -> Vec<(String, String)> {
        customer_entries(&p.lock().store.state, "jupiter", &Caller::account("bob", crate::session::How::Token))
            .into_iter()
            .map(|e| (e.group, e.name))
            .collect()
    }

    #[test]
    fn the_menu_is_in_order() {
        let (p, _dir) = panel();
        let (one, two) = (Item::Link(link("one", "own", 2)), Item::Link(link("two", "own", 1)));
        install(&p, vec![group("own", 5), group("first", 1), one, two]).unwrap();
        install(&p, vec![Item::Link(link("three", "first", 1)), Item::Link(link("four", "software", 9))]).unwrap();
        let expected = [("software", "Link four"), ("first", "Link three"), ("own", "Link two"), ("own", "Link one")];
        assert_eq!(entries(&p), expected.map(|(g, n)| (g.to_owned(), n.to_owned())));
        // Another version replaces the first.
        install(&p, vec![Item::Link(Link { name: "Newer".into(), ..link("one", "own", 0) })]).unwrap();
        assert_eq!(entries(&p)[2].1, "Newer");
        assert_eq!(entries(&p).len(), 4);
    }

    #[test]
    fn a_group_stays_while_it_is_used() {
        let (p, _dir) = panel();
        install(&p, vec![group("own", 5), Item::Link(link("one", "own", 1))]).unwrap();
        install(&p, vec![Item::Link(link("two", "own", 1))]).unwrap();
        let remove = |theme: &str, links: &[&str]| {
            let links = links.iter().map(|l| l.to_string()).collect();
            root(&p, Op::Uninstall { theme: theme.into(), groups: vec!["own".into()], links })
        };
        assert!(remove("other", &["one"]).is_err());
        let Reply::Changed(notes) = remove("jupiter", &["one"]).unwrap() else { panic!() };
        assert_eq!(notes.len(), 1);
        assert_eq!(entries(&p).len(), 1);
        remove("jupiter", &["two"]).unwrap();
        assert!(p.lock().store.state.plugins.items.is_empty());
        assert!(remove("jupiter", &["two"]).is_err());
    }

    #[test]
    fn bad_items_are_refused() {
        let (p, _dir) = panel();
        let good = || link("one", "software", 1);
        for bad in [
            Link { id: "a b".into(), ..good() },
            Link { group: "nowhere".into(), ..good() },
            Link { uri: "javascript:alert(1)//../".into(), ..good() },
            Link { uri: "../../etc/passwd".into(), ..good() },
            Link { uri: "/etc/passwd".into(), ..good() },
            Link { uri: "https://a b".into(), ..good() },
            Link { target: Some("a\" b".into()), ..good() },
            Link { feature: "a,b".into(), ..good() },
            Link { name: "a\nb".into(), ..good() },
            Link { icon: Some(Icon { kind: "text/html".into(), content: Default::default() }), ..good() },
        ] {
            assert!(install(&p, vec![Item::Link(bad.clone())]).is_err(), "{bad:?}");
        }
        assert!(install(&p, vec![group("software", 1)]).is_err());
        install(&p, vec![Item::Link(good())]).unwrap();
    }

    #[test]
    fn administrators_see_what_they_may_open() {
        let app = |acls: &[&str]| Application {
            name: "shop".into(),
            services: vec!["whostmgr".into()],
            acls: acls.iter().map(|a| a.to_string()).collect(),
            entry_url: Some("cgi/shop.cgi".into()),
            ..Default::default()
        };
        let some = Caller {
            user: "ann".into(),
            acls: ["list-accts".to_owned()].into(),
            how: How::Token,
            reach: Reach::Everything,
            member: None,
            mailbox: None,
            program: false,
        };
        assert!(server_entry(&some, &app(&["all"])).is_none());
        assert!(server_entry(&some, &app(&["all", "list-accts"])).is_some());
        assert_eq!(server_entry(&some, &app(&["any"])).unwrap().target.as_deref(), Some("_blank"));
        assert!(server_entry(&some, &Application { entry_url: None, ..app(&["any"]) }).is_none());
        assert!(server_entry(&some, &Application { services: vec!["cpanel".into()], ..app(&["any"]) }).is_none());
    }

    #[test]
    fn a_feature_that_is_off_hides_and_closes() {
        use panelkeel_proto::features;
        let (p, _dir) = panel();
        let ask = |op| p.handle(Request { auth: Auth::LocalRoot, op }, true).unwrap();
        ask(crate::every::create("bob"));
        let l = |id: &str, feature: &str, uri: &str, listed| {
            Item::Link(Link { feature: feature.into(), uri: uri.into(), listed, ..link(id, "software", 1) })
        };
        let all = vec![
            l("shop", "shop", "shop/index.live.php", true),
            l("cart", "cart", "shop/cart.php?a=b", true),
            l("quiet", "quiet", "quiet/x.php", false),
            l("sql", "mysql", "sql.php", true),
        ];
        install(&p, all).unwrap();
        let AnyReply::Features(features::Reply::Known(known)) = ask(AnyOp::Features(features::Op::Known)) else {
            panic!()
        };
        let plugins: Vec<_> = known.iter().filter(|f| f.plugin).map(|f| f.id.as_str()).collect();
        assert_eq!(plugins, ["shop", "cart"]);
        let open = |file: &str| may_open(&p.lock().store.state, &Caller::account("bob", How::Token), file);
        let off = |feature: &str| {
            let settings = [(feature.to_owned(), Some(false))].into();
            ask(AnyOp::Features(features::Op::SetOverrides { user: "bob".into(), settings }));
        };
        assert_eq!(["shop/index.live.php", "shop/cart.php", "shop/a/b.js", "sql.php"].map(open), [true; 4]);
        off("shop");
        off("mysql");
        assert_eq!(entries(&p).into_iter().map(|e| e.1).collect::<Vec<_>>(), ["Link cart", "Link quiet"]);
        assert_eq!(["shop/index.live.php", "sql.php"].map(open), [false; 2]);
        // Another link of the same folder is still open, and with it what both may use.
        assert_eq!(["shop/cart.php", "shop/a/b.js", "other.php", "shopping/x.php"].map(open), [true; 4]);
        off("cart");
        assert_eq!(["shop/cart.php", "shop/a/b.js", "shop/other.php"].map(open), [false; 3]);
        assert!(install(&p, vec![l("x", "all", "x.php", true)]).is_err());
    }
}
