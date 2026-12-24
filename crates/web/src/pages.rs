//! The HTML of every page: sign-in, messages, and the frame around a screen.
//! What a screen shows is built in the browser by its module in `ui/`.

use crate::assets::{address, text};
use crate::brand;
use crate::screens::{self, Screen};
use panelkeel_proto::accounts::{Brand, Shown};
use panelkeel_proto::external::{Button, RETURN, START};
use panelkeel_proto::plugins::{Entry, TITLE};
use panelkeel_proto::session::Service;
use std::collections::BTreeSet;

pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out += "&amp;",
            '<' => out += "&lt;",
            '>' => out += "&gt;",
            '"' => out += "&quot;",
            '\'' => out += "&#39;",
            c => out.push(c),
        }
    }
    out
}

/// A text from the catalogue, ready for a page.
fn t(key: &str) -> String {
    escape(text(key))
}

/// A picture from `icons.svg`, for decoration. `ui/kit/dom.js` copies one to make others.
fn icon(name: &str) -> String {
    format!("<svg class=\"icon\" aria-hidden=\"true\"><use href=\"{}#{name}\"/></svg>", address("icons.svg"))
}

/// The address of a file of the provider's look.
fn brand_file(token: &str, brand: &Brand, name: &str) -> String {
    format!("/{}/brand/{name}?{}", escape(token), brand::version(brand))
}

/// The product's sign and name.
fn product() -> String {
    format!("<p class=\"product\">{}{}</p>", icon("mark"), escape(crate::PRODUCT_NAME))
}

/// `look` is the provider's own, with the security token for its files.
fn page(service: Service, title: &str, class: &str, look: Option<(&str, &Brand)>, body: &str) -> String {
    let (mut picture, mut style) = (address("icon.svg"), String::new());
    if let Some((token, look)) = look {
        let file = |name: &str| brand_file(token, look, name);
        if !look.brand.favicon.is_empty() {
            picture = file("favicon");
        }
        style = format!("<link rel=\"stylesheet\" href=\"{}\">", file("style.css"));
    }
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\" data-service=\"{service}\"><head><meta charset=\"utf-8\">\
<title>{title}</title><meta name=\"viewport\" content=\"width=device-width\">\
<meta name=\"color-scheme\" content=\"light dark\"><link rel=\"icon\" href=\"{icon}\">\
<link rel=\"stylesheet\" href=\"{css}\">{style}</head><body class=\"{class}\">{body}</body></html>\n",
        service = screens::folder(service),
        icon = picture,
        css = address("panel.css"),
    )
}

fn small(service: Service, title: &str, body: &str) -> String {
    let body = format!("<main class=\"small\">{}<h1>{title}</h1>{body}</main>", product());
    page(service, &format!("{title} - {}", escape(crate::PRODUCT_NAME)), "alone", None, &body)
}

/// What is wrong, and what the field with the cursor says about it: the reader of a screen reader hears it first.
fn problem(key: Option<&str>) -> (String, &'static str) {
    let note = |p| format!("<p class=\"note bad\" id=\"problem\" role=\"alert\">{}</p>", t(p));
    (key.map(note).unwrap_or_default(), if key.is_some() { " aria-describedby=\"problem\"" } else { "" })
}

fn name_and_password(service: Service, described: &str, autocomplete: bool) -> String {
    let filled = |by: &'static str| if autocomplete { by } else { "off" };
    let user = if service == Service::Mail { t("signin.mailbox") } else { t("signin.user") };
    format!(
        "<div class=\"field\"><label for=\"user\">{user}</label><input id=\"user\" name=\"user\" \
autocomplete=\"{name}\" autocapitalize=\"none\" spellcheck=\"false\" required autofocus{described}></div>\
<div class=\"field\"><label for=\"pass\">{pass}</label><input id=\"pass\" name=\"pass\" type=\"password\" \
autocomplete=\"{word}\" required></div>",
        name = filled("username"),
        word = filled("current-password"),
        pass = t("signin.password"),
    )
}

fn provider_button(b: &Button) -> String {
    let id = escape(&b.provider);
    let picture = if b.icon.is_empty() { String::new() } else { format!("<img alt=\"\" src=\"/sign-in-icon/{id}\">") };
    format!(
        "<a class=\"button provider\" data-provider=\"{id}\" href=\"/{START}/{id}\">{picture}{}</a>",
        escape(&b.label)
    )
}

/// The colours that the administrator chose for the buttons.
pub fn button_style(buttons: &[Button]) -> String {
    // Anything else could end the rule and begin another.
    let hex = |c: &str| c.len() == 6 && c.bytes().all(|b| b.is_ascii_hexdigit());
    let good = |b: &&Button| hex(&b.color) && hex(&b.text_color) && !b.provider.contains(['"', '\\', '\n']);
    let rule = |b: &Button| {
        format!(
            ".provider[data-provider=\"{}\"] {{ background: #{}; color: #{}; }}\n",
            b.provider, b.color, b.text_color
        )
    };
    buttons.iter().filter(good).map(rule).collect()
}

/// `problem` names a text.
pub fn sign_in(service: Service, wrong: Option<&str>, buttons: &[Button], autocomplete: bool) -> String {
    let others: String = buttons.iter().map(provider_button).collect();
    let others = if others.is_empty() {
        others
    } else {
        // Allowed in the body for this kind of link, and only this page needs it.
        format!(
            "<link rel=\"stylesheet\" href=\"/sign-in-buttons.css\"><p class=\"or\">{}</p>\
<div class=\"providers\">{others}</div>",
            t("signin.or")
        )
    };
    let title = match service {
        Service::Customer => t("signin.customer"),
        Service::Admin => t("signin.server"),
        Service::Mail => t("signin.webmail"),
    };
    let (problem, described) = problem(wrong);
    let fields = name_and_password(service, described, autocomplete);
    let go = t("signin.go");
    let form = format!("<form method=\"post\" action=\"/login/\">{fields}<button class=\"main\">{go}</button></form>");
    small(service, &title, &format!("{problem}{form}{others}"))
}

/// Somebody whom the provider confirmed, but whom no account here knows. `person` is how the provider calls them.
pub fn connect(
    service: Service,
    id: &str,
    provider: &str,
    person: Option<&str>,
    wrong: Option<&str>,
    autocomplete: bool,
) -> String {
    let (problem, described) = problem(wrong);
    let person = person.map(|p| format!("<p><strong>{}</strong></p>", escape(p))).unwrap_or_default();
    let named = |key: &str| escape(&text(key).replace("{provider}", provider));
    small(
        service,
        &named("external.connecttitle"),
        &format!(
            "{problem}{person}<p>{about}</p><form method=\"post\" action=\"/{RETURN}/{id}\">{fields}\
<button class=\"main\">{go}</button></form><p><a href=\"/login/\">{back}</a></p>",
            about = named("external.connectabout"),
            id = escape(id),
            fields = name_and_password(service, described, autocomplete),
            go = t("external.connect"),
            back = t("signin.back"),
        ),
    )
}

/// One identity can open several accounts.
pub fn choose_login(service: Service, id: &str, provider: &str, person: &str, logins: &[String]) -> String {
    let button = |l: &String| format!("<button name=\"login\" value=\"{0}\">{0}</button>", escape(l));
    small(
        service,
        &t("external.choosetitle"),
        &format!(
            "<p>{} · {}</p><form method=\"post\" action=\"/{RETURN}/{}\" class=\"providers\">{}</form>",
            escape(provider),
            escape(person),
            escape(id),
            logins.iter().map(button).collect::<String>(),
        ),
    )
}

/// While another program gets ready. The browser asks again by itself.
pub fn waiting(service: Service) -> String {
    small(service, &t("external.waiting"), &format!("<p role=\"status\">{}</p>", t("external.waitingabout")))
}

/// The second step of a sign-in. `ticket` proves that the password was right.
/// `to` is the address of the form.
pub fn code(service: Service, ticket: &str, problem: Option<&str>, to: &str) -> String {
    let problem = problem
        .map(|p| format!("<p class=\"note bad\" id=\"problem\" role=\"alert\">{}</p>", t(p)))
        .unwrap_or_default();
    small(
        service,
        &t("signin.codetitle"),
        &format!(
            "{problem}<p id=\"about\">{about}</p><form method=\"post\" action=\"{to}\">\
<input type=\"hidden\" name=\"ticket\" value=\"{ticket}\">\
<div class=\"field\"><label for=\"code\">{code}</label><input id=\"code\" name=\"code\" inputmode=\"numeric\" \
autocomplete=\"one-time-code\" maxlength=\"12\" required autofocus aria-describedby=\"{described}\"></div>\
<button class=\"main\">{go}</button></form><p><a href=\"/login/\">{back}</a></p>",
            ticket = escape(ticket),
            to = escape(to),
            described = if problem.is_empty() { "about" } else { "problem about" },
            about = t("signin.codeabout"),
            code = t("signin.code"),
            go = t("signin.go"),
            back = t("signin.back"),
        ),
    )
}

/// For the link in a message. `problem` is a text from here or from the broker.
pub fn set_password(login: &str, code: &str, problem: Option<&str>) -> String {
    let problem = problem
        .map(|p| format!("<p class=\"note bad\" id=\"problem\" role=\"alert\">{}</p>", escape(p)))
        .unwrap_or_default();
    let described = if problem.is_empty() { "" } else { " aria-describedby=\"problem\"" };
    small(
        Service::Customer,
        &t("setpassword.title"),
        &format!(
            "{problem}<form method=\"post\" action=\"/setpassword\">\
<input type=\"hidden\" name=\"code\" value=\"{code}\">\
<div class=\"field\"><label for=\"user\">{user}</label><input id=\"user\" name=\"user\" autocomplete=\"username\" \
readonly value=\"{login}\"></div>\
<div class=\"field\"><label for=\"pass\">{new}</label><input id=\"pass\" name=\"pass\" type=\"password\" \
autocomplete=\"new-password\" required autofocus{described}></div>\
<div class=\"field\"><label for=\"again\">{again}</label><input id=\"again\" name=\"again\" type=\"password\" \
autocomplete=\"new-password\" required></div>\
<button class=\"main\">{go}</button></form>",
            code = escape(code),
            login = escape(login),
            user = t("signin.user"),
            new = t("setpassword.new"),
            again = t("setpassword.again"),
            go = t("setpassword.go"),
        ),
    )
}

pub fn password_set(login: &str, team: bool) -> String {
    let next = if team {
        format!("<p><a href=\"/login/\">{}</a></p>", t("signin.back"))
    } else {
        format!("<p>{}</p>", t("setpassword.services"))
    };
    small(Service::Customer, &t("setpassword.done"), &format!("<p>{}</p>{next}", escape(login)))
}

/// `key` names a text.
pub fn message(service: Service, key: &str) -> String {
    small(service, &t(key), &format!("<p><a href=\"/login/\">{}</a></p>", t("signin.back")))
}

/// `key` names a text. `why` comes from the broker.
pub fn refusal(service: Service, key: &str, why: &str) -> String {
    small(service, &t(key), &format!("<p>{}</p>", escape(why)))
}

/// Who is signed in, and where.
pub struct Who<'a> {
    pub service: Service,
    pub security_token: &'a str,
    pub user: &'a str,
    /// The account's domain, or the server's host name.
    pub place: &'a str,
    /// Privileges, or the account's features.
    pub may: &'a BTreeSet<String>,
    /// Only those that the person may open.
    pub plugins: &'a [Entry],
    /// What the provider wants its customers to see. Nothing for administrators.
    pub shown: &'a Shown,
}

/// One entry of the menu and of the overview, ready for a page.
struct Tool {
    /// Its attributes, with quotes.
    link: String,
    here: bool,
    icon: String,
    name: String,
    about: String,
    words: String,
}

impl Tool {
    fn own(who: &Who, s: &Screen, screen: Option<&Screen>) -> Self {
        let text = |part: &str| t(&format!("{}.{}.{part}", screens::folder(who.service), s.path));
        Self {
            link: format!("href=\"/{}/{}\"", escape(who.security_token), s.path),
            here: screen.is_some_and(|now| now.path == s.path || now.within == Some(s.path)),
            icon: icon(s.path),
            name: text("name"),
            about: text("about"),
            words: text("words"),
        }
    }

    fn plugin(who: &Who, e: &Entry, path: &str) -> Self {
        let base = format!("/{}/", who.security_token);
        let web = e.address.starts_with("https://") || e.address.starts_with("http://");
        let address = if web { e.address.clone() } else { format!("{base}{}", e.address) };
        let target = e.target.as_ref().map(|t| format!(" target=\"{}\"", escape(t))).unwrap_or_default();
        Self {
            link: format!("href=\"{}\"{target} rel=\"noopener noreferrer\"", escape(&address)),
            here: !web && e.address.split('?').next() == Some(path),
            icon: match &e.icon {
                Some(i) => format!("<img class=\"icon\" alt=\"\" src=\"{}\">", escape(&format!("{base}{i}"))),
                None => icon("plugins"),
            },
            name: escape(&e.name),
            about: escape(&e.about),
            words: escape(&e.words),
        }
    }
}

/// The panel's own tools, then those of plugins, in the same groups where they fit.
fn tools(who: &Who, screen: Option<&Screen>, path: &str) -> Vec<(String, Vec<Tool>)> {
    let own = screens::groups(who.service, who.may);
    let mut out: Vec<(&str, String, Vec<Tool>)> = vec![];
    for (group, tools) in &own {
        let tools = tools.iter().map(|s| Tool::own(who, s, screen)).collect();
        out.push((group, t(&format!("groups.{group}")), tools));
    }
    for e in who.plugins {
        let tool = Tool::plugin(who, e, path);
        // A plugin's group is its own, even if the panel has one with the same ID.
        let name = e.group_name.as_ref().map_or_else(|| t(&format!("groups.{}", e.group)), |n| escape(n));
        match out.iter_mut().find(|(id, n, _)| *id == e.group && *n == name) {
            Some((_, _, tools)) => tools.push(tool),
            None => out.push((&e.group, name, vec![tool])),
        }
    }
    out.into_iter().map(|(_, name, tools)| (name, tools)).collect()
}

/// The frame around a screen. Without a screen, the overview of all tools.
pub fn screen(who: &Who, screen: Option<&Screen>) -> String {
    let folder = screens::folder(who.service);
    let place = escape(who.place);
    let tools = tools(who, screen, "");
    let (title, content, module) = match screen {
        Some(s) if !s.is_open(who.may) => {
            let name = t(&format!("{folder}.{}.name", s.path));
            let closed = t("frame.closed");
            let content = format!("<h1>{name}</h1><div id=\"screen\"><p class=\"note info\">{closed}</p></div>");
            (name, content, None)
        }
        Some(s) => {
            let own = |part: &str| t(&format!("{folder}.{}.{part}", s.path));
            let content = format!(
                "<h1>{}</h1><p class=\"about\">{}</p><div id=\"screen\"><p class=\"wait\">{}</p></div>",
                own("name"),
                own("about"),
                t("frame.wait")
            );
            (own("name"), content, Some(s.path))
        }
        None => {
            let mut overview = String::new();
            for (group, tools) in &tools {
                overview += &format!("<section><h2>{group}</h2><ul>");
                for Tool { link, icon, name, about, words, .. } in tools {
                    let about = if about.is_empty() { String::new() } else { format!("<p>{about}</p>") };
                    overview += &format!("<li data-words=\"{group} {words}\">{icon}<a {link}>{name}</a>{about}</li>");
                }
                overview += "</ul></section>";
            }
            let content = format!(
                "<div class=\"top\"><h1>{place}</h1><div class=\"find\" role=\"search\">{glass}\
<label class=\"hidden\" for=\"find\">{find}</label>\
<input type=\"search\" id=\"find\" placeholder=\"{find}\" autocomplete=\"off\"></div></div>\
<p id=\"found\" role=\"status\"></p>{provider}<div id=\"screen\"><p class=\"wait\">{wait}</p></div>\
<div class=\"below\"><div class=\"overview\">{overview}</div><aside id=\"beside\"><dl class=\"facts\">\
<div><dt>{user}</dt><dd>{who}</dd></div></dl></aside></div>",
                provider = provider(who.shown),
                glass = icon("search"),
                wait = t("frame.wait"),
                user = t("frame.user"),
                who = escape(who.user),
                find = t("frame.find"),
            );
            (t("frame.home"), content, Some("home"))
        }
    };
    let module =
        module.map(|m| format!("<script type=\"module\" src=\"{}\"></script>", address(&format!("{folder}/{m}.js"))));
    let end = format!(
        "<noscript><p class=\"note bad\">{}</p></noscript></main>{}",
        t("frame.noscript"),
        module.unwrap_or_default()
    );
    frame(who, &tools, screen.is_none(), &title, &format!("{content}{end}"))
}

/// Whom to ask, and what is new.
fn provider(shown: &Shown) -> String {
    let (name, url) = (escape(&shown.contact.name), escape(&shown.contact.url));
    let label = if name.is_empty() { &url } else { &name };
    let mut out = match (label.is_empty(), url.is_empty()) {
        (true, _) => String::new(),
        (_, true) => format!("<p class=\"about\">{}: {label}</p>", t("frame.contact")),
        _ => format!("<p class=\"about\">{}: <a href=\"{url}\">{label}</a></p>", t("frame.contact")),
    };
    if !shown.news.is_empty() {
        let news = escape(&shown.news);
        out += &format!("<div class=\"note info\"><h2>{}</h2><p class=\"lines\">{news}</p></div>", t("frame.news"));
    }
    out
}

/// What a plugin puts before and after its own page. The title is for the plugin to fill in.
pub fn frame_for_plugin(who: &Who, path: &str) -> (String, String) {
    const CONTENT: &str = "%PANELKEEL-CONTENT%";
    let content = format!("<h1>{TITLE}</h1>{CONTENT}</main>");
    let html = frame(who, &tools(who, None, path), false, TITLE, &content);
    html.split_once(CONTENT).map(|(a, b)| (a.into(), b.into())).unwrap_or_default()
}

/// The page around a content that ends the element `main`.
fn frame(who: &Who, tools: &[(String, Vec<Tool>)], home: bool, title: &str, content: &str) -> String {
    let base = format!("/{}/", escape(who.security_token));
    let webmail = who.service == Service::Mail;
    let current = |here: bool| if here { " aria-current=\"page\"" } else { "" };
    // The webmail program has the place without a name there.
    let first = if webmail { "home" } else { "" };
    let mut menu = format!(
        "<li class=\"start\"><a href=\"{base}{first}\"{}>{}{}</a></li>",
        current(home),
        icon("home"),
        t("frame.home")
    );
    if webmail {
        menu += &format!("<li class=\"start\"><a href=\"{base}\">{}{}</a></li>", icon("inbox"), t("frame.inbox"));
    }
    for (group, tools) in tools {
        menu += &format!("<li><h2>{group}</h2><ul>");
        for Tool { link, here, icon, name, .. } in tools {
            menu += &format!("<li><a {link}{}>{icon}{name}</a></li>", current(*here));
        }
        menu += "</ul></li>";
    }
    let links = [(&who.shown.brand.help, "frame.help"), (&who.shown.brand.documentation, "frame.documentation")];
    let links: String = links
        .iter()
        .filter(|(to, _)| !to.url.is_empty())
        .map(|(to, name)| {
            let to = escape(&to.url);
            format!("<li><a href=\"{to}\" target=\"_blank\" rel=\"noopener noreferrer\">{}</a></li>", t(name))
        })
        .collect();
    if !links.is_empty() {
        menu += &format!("<li><h2>{}</h2><ul>{links}</ul></li>", t("frame.help"));
    }
    let note = match (who.shown.must_change, who.shown.demo) {
        (true, _) => format!("<p class=\"note warn\">{}</p>", t("frame.mustchange")),
        (_, true) => format!("<p class=\"note info\">{}</p>", t("frame.demo")),
        _ => String::new(),
    };
    let look = Some(&who.shown.brand).filter(|b| **b != Brand::default());
    let product = match look.and_then(|b| Some((b, brand::logo(b)?))) {
        Some((b, name)) => format!(
            "<p class=\"product\"><img class=\"logo\" src=\"{}\" alt=\"{}\"></p>",
            brand_file(who.security_token, b, name),
            escape(&b.brand.logo.description)
        ),
        None => product(),
    };
    let place = escape(who.place);
    let may = who.may.iter().map(String::as_str).collect::<Vec<_>>().join(" ");
    let body = format!(
        "<a class=\"skip\" href=\"#main\">{skip}</a><header>{product}<div class=\"plate\"><strong>{place}</strong>\
<span>{role}</span></div><button type=\"button\" id=\"menu-button\" aria-expanded=\"false\" aria-controls=\"menu\">\
{menu_name}</button><nav id=\"menu\" aria-label=\"{menu_name}\"><ul>{menu}</ul>\
<form method=\"post\" action=\"{base}logout/\"><button>{leave}{out}</button></form></nav>\
</header><main id=\"main\" tabindex=\"-1\" data-user=\"{user}\" data-place=\"{place}\" \
data-may=\"{may}\"{mailbox}{must}>{note}{content}\
<script type=\"module\" src=\"{shell}\"></script>",
        skip = t("frame.skip"),
        role = match who.service {
            Service::Customer => t("frame.customer.role").replace("{user}", &escape(who.user)),
            Service::Admin if who.user == "root" => t("frame.server.role"),
            Service::Admin => t("frame.server.reseller").replace("{user}", &escape(who.user)),
            Service::Mail => t("frame.webmail.role"),
        },
        menu_name = t("frame.menu"),
        out = t("frame.signout"),
        leave = icon("signout"),
        user = escape(who.user),
        shell = address("kit/shell.js"),
        may = escape(&may),
        // The screens that customers have too then show only this one.
        mailbox = if webmail { format!(" data-mailbox=\"{}\"", escape(who.user)) } else { String::new() },
        must = if who.shown.must_change { " data-must" } else { "" },
    );
    page(
        who.service,
        &format!("{title} - {place}"),
        if home { "app home" } else { "app" },
        look.map(|b| (who.security_token, b)),
        &body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(text: &str) -> Vec<Entry> {
        let entry = |group: &str, group_name: Option<&str>| Entry {
            group: group.into(),
            group_name: group_name.map(Into::into),
            name: text.into(),
            about: text.into(),
            words: text.into(),
            address: format!("frontend/x/{text}"),
            icon: Some(text.into()),
            target: Some(text.into()),
        };
        vec![entry("software", None), entry("own", Some(text))]
    }

    #[test]
    fn values_cannot_become_markup() {
        for service in [Service::Customer, Service::Admin, Service::Mail] {
            let bad = "<script>\"'&";
            let mut shown = Shown { news: bad.into(), ..Default::default() };
            (shown.contact.name, shown.contact.url) = (bad.into(), bad.into());
            shown.brand.help.url = bad.into();
            shown.brand.brand.logo.description = bad.into();
            shown.brand.brand.logo.for_dark_background = "PHN2Zz4=".into();
            let may = [bad.to_owned(), "all".into()].into();
            let who = Who {
                service,
                security_token: "cpsess0000000000",
                user: bad,
                place: bad,
                may: &may,
                plugins: &entries(bad),
                shown: &shown,
            };
            for s in screens::all(service).iter().map(Some).chain([None]) {
                let html = screen(&who, s);
                assert!(html.contains("&lt;script&gt;&quot;&#39;&amp;") && !html.contains("<script>"));
            }
        }
        assert!(!message(Service::Customer, "<b>").contains("<b>"));
        assert!(!code(Service::Customer, "\"><b>", None, "/login/").contains("<b>"));
        let bad = "\"><b>\\";
        let button = Button {
            provider: bad.into(),
            name: bad.into(),
            label: bad.into(),
            color: "red;}".into(),
            text_color: "ffffff".into(),
            icon: "AAAA".into(),
            icon_type: String::new(),
            link: bad.into(),
            documentation: String::new(),
        };
        assert!(!sign_in(Service::Mail, None, std::slice::from_ref(&button), true).contains("<b>"));
        assert_eq!(button_style(&[button]), "");
        assert!(!connect(Service::Admin, bad, bad, Some(bad), None, true).contains("<b>"));
        assert!(!choose_login(Service::Admin, bad, bad, bad, &[bad.into()]).contains("<b>"));
    }

    #[test]
    fn plugins_get_the_frame() {
        let mut plugins = entries("shop");
        plugins[0].address = "https://example.com/?a=1&b=2".into();
        let may = BTreeSet::new();
        let who = Who {
            service: Service::Customer,
            security_token: "cpsess0000000000",
            user: "bob",
            place: "h",
            may: &may,
            plugins: &plugins,
            shown: &Shown::default(),
        };
        let (header, footer) = frame_for_plugin(&who, "frontend/x/shop");
        assert_eq!((header.matches(TITLE).count(), footer.matches(TITLE).count()), (2, 0));
        assert!(header.contains(
            "href=\"/cpsess0000000000/frontend/x/shop\" target=\"shop\" rel=\"noopener noreferrer\" aria-current"
        ));
        assert!(header.contains("href=\"https://example.com/?a=1&amp;b=2\""));
        assert!(footer.starts_with("</main>") && footer.trim_end().ends_with("</html>"));
        // The names of the groups that plugins may use.
        assert!(!screen(&who, None).contains("groups."));
    }

    #[test]
    fn the_menu_marks_where_you_are() {
        let may = ["all".to_owned()].into();
        let who = Who {
            service: Service::Admin,
            security_token: "cpsess0000000000",
            user: "root",
            place: "host",
            may: &may,
            plugins: &[],
            shown: &Shown::default(),
        };
        let account = screens::all(who.service).iter().find(|s| s.path == "account").unwrap();
        let html = screen(&who, Some(account));
        assert!(html.contains("<a href=\"/cpsess0000000000/accounts\" aria-current=\"page\">"));
        assert_eq!(html.matches("aria-current").count(), 1);
        assert!(!html.contains("cpsess0000000000/account\""), "not in the menu");
    }

    #[test]
    fn only_what_works_is_offered() {
        let token = "cpsess0000000000";
        let page = |service, may: &[&str], path: Option<&str>| {
            let may = may.iter().map(|m| (*m).to_owned()).collect();
            let who = Who {
                service,
                security_token: token,
                user: "alice",
                place: "host",
                may: &may,
                plugins: &[],
                shown: &Shown::default(),
            };
            screen(&who, path.map(|p| screens::all(service).iter().find(|s| s.path == p).unwrap()))
        };
        let reseller = page(Service::Admin, &["list-accts"], None);
        assert!(reseller.contains("/accounts\"") && !reseller.contains("/resellers\""));
        assert!(!page(Service::Customer, &["mysql"], None).contains("/zones\""));
        // The address alone does not help either.
        let refused = page(Service::Admin, &["list-accts"], Some("resellers"));
        assert!(refused.contains(&t("frame.closed")) && !refused.contains("resellers.js"));
        assert!(page(Service::Admin, &["all"], Some("resellers")).contains("resellers.js"));
    }
}
