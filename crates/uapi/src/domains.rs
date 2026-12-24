//! UAPI `SubDomain`, `AddonDomain`, `Park`, `DomainLookup`, `DomainInfo` and
//! `Mime`.

use crate::{Ctx, Handled, Handler, Stop, tools, unexpected, web};
use panelkeel_proto::domains::{Account, Changed, Kind, Op, RESERVED, Redirect, Reply, Website, Www};
use serde_json::{Map, Value, json};

pub const SUB_DOMAIN: &[(&str, Handler)] = &[
    ("addsubdomain", add_subdomain),
    ("changedocroot", change_docroot),
    ("delsubdomain", delete_subdomain),
    ("getreservedsubdomains", reserved),
    ("listsubdomains", list_subdomains),
    ("validregex", valid_regex),
];
pub const ADDON_DOMAIN: &[(&str, Handler)] = &[
    ("addaddondomain", add_addon_domain),
    ("deladdondomain", delete_addon_domain),
    ("listaddondomains", list_addon_domains),
];
pub const PARK: &[(&str, Handler)] = &[("listparkeddomains", list_aliases), ("park", park), ("unpark", unpark)];
pub const DOMAIN_LOOKUP: &[(&str, Handler)] = &[
    ("countbasedomains", count_base_domains),
    ("getbasedomains", base_domains),
    ("getdocroot", docroot),
    ("getdocroots", docroots),
];
pub const DOMAIN_INFO: &[(&str, Handler)] = &[
    ("domains_data", domains_data),
    ("list_domains", list_domains),
    ("main_domain_builtin_subdomain_aliases", builtin_aliases),
    ("primary_domain", primary_domain),
    ("single_domain_data", single_domain_data),
];
pub const MIME: &[(&str, Handler)] = &[
    ("add_handler", tools::ADD_HANDLER),
    ("add_hotlink", web::add_hotlink),
    ("add_mime", tools::add_type),
    ("add_redirect", add_redirect),
    ("delete_handler", tools::DELETE_HANDLER),
    ("delete_hotlink", web::delete_hotlink),
    ("delete_mime", tools::remove_type),
    ("delete_redirect", delete_redirect),
    ("get_redirect", get_redirect),
    ("list_handlers", tools::list_handlers),
    ("list_hotlinks", web::list_hotlinks),
    ("list_mime", tools::list_types),
    ("list_redirects", list_redirects),
    ("redirect_info", tools::redirect_info),
];

pub(crate) fn account(c: &Ctx) -> Result<Account, Stop> {
    match c.call(panelkeel_proto::Op::Domains(Op::List { account: Some(c.user.into()) }))? {
        panelkeel_proto::Reply::Domains(Reply::Accounts(mut all)) if all.len() == 1 => Ok(all.remove(0)),
        _ => Err(unexpected()),
    }
}

/// Makes a change. What the caller should know becomes messages.
pub(crate) fn change(c: &Ctx, op: Op) -> Result<Changed, Stop> {
    let panelkeel_proto::Reply::Domains(Reply::Changed(done)) = c.call(panelkeel_proto::Op::Domains(op))? else {
        return Err(unexpected());
    };
    c.notes.borrow_mut().extend(done.notes.iter().cloned());
    Ok(*done)
}

/// The main domain. Every account has one.
fn main(a: &Account) -> Result<&Website, Stop> {
    a.websites.first().ok_or_else(unexpected)
}

fn text(c: &Ctx, name: &str) -> Result<String, Stop> {
    let value = c.params.required(name)?;
    Ok(if c.params.flag("disallowdot")? == Some(true) { value.replace('.', "") } else { value.into() })
}

/// Says so if the caller switched something on that changes nothing here.
pub(crate) fn no_effect(c: &Ctx, name: &str, why: &str) -> Result<(), Stop> {
    if c.params.flag(name)? == Some(true) {
        c.notes.borrow_mut().push(format!("“{name}” changed nothing: {why}"));
    }
    Ok(())
}

pub(crate) const NO_TEMPORARY: &str = "there are no temporary domains on this server.";
// Undocumented for these functions.
const NO_FORCE: &str = "the checks of a new domain cannot be left out.";

/// `sub_example.com`, the form of `domainkey`, or the complete name. Host names have no underscores.
fn from_key(key: &str) -> String {
    key.replacen('_', ".", 1)
}

fn relative<'a>(a: &Account, w: &'a Website) -> &'a str {
    w.docroot.strip_prefix(&a.home).map_or(&w.docroot, |r| r.trim_start_matches('/'))
}

fn label(w: &Website) -> &str {
    w.domain.strip_suffix(w.parent.as_str()).unwrap_or(&w.domain).trim_end_matches('.')
}

/// Where the whole domain is redirected to, if it is.
fn redirect_of<'a>(a: &'a Account, domain: &str) -> Option<&'a str> {
    a.redirects.iter().find(|r| r.domain == domain && r.path == "/").map(|r| r.target.as_str())
}

/// Whether visitors always end up on https.
pub(crate) fn https_only(a: &Account, domain: &str) -> bool {
    a.redirects.iter().any(|r| {
        let to = r.target.strip_prefix("https://").map(|t| t.trim_end_matches('/'));
        r.domain == domain && r.path == "/" && r.wildcard && r.www == Www::Both && to == Some(domain)
    })
}

fn is_wildcard(domain: &str) -> bool {
    domain.starts_with("*.")
}

/// The documented row of the three list functions, for domains of one kind.
pub(crate) fn rows(c: &Ctx, kind: Kind) -> Result<Vec<Value>, Stop> {
    let a = account(c)?;
    let filter = c.params.text("regex").map(pattern).transpose()?;
    let status = c.params.flag("return_https_redirect_status")? == Some(true);
    let mut out = Vec::new();
    for (_, domain, w) in a.domains().into_iter().filter(|(k, ..)| *k == kind) {
        if filter.as_ref().is_some_and(|f| !f.is_match(domain)) {
            continue;
        }
        let dir = relative(&a, w);
        let mut row = json!({
            "domain": domain, "basedir": dir, "dir": w.docroot, "reldir": format!("home:{dir}"),
            "status": redirect_of(&a, domain).unwrap_or_default(),
            "web_subdomain_aliases": if is_wildcard(domain) { vec![] } else { vec!["www"] },
        });
        if kind != Kind::Alias {
            row["domainkey"] = json!(format!("{}_{}", label(w), w.parent));
            row["rootdomain"] = json!(w.parent);
            row["subdomain"] = json!(label(w));
        }
        if kind == Kind::Addon {
            row["fullsubdomain"] = json!(w.domain);
        }
        if status {
            row["can_https_redirect"] = json!(w.trusted as u8);
            row["is_https_redirecting"] = json!(https_only(&a, domain) as u8);
        }
        out.push(row);
    }
    Ok(out)
}

/// Not Perl's: look-around and references to earlier groups are missing.
fn pattern(text: &str) -> Result<regex::Regex, String> {
    regex::RegexBuilder::new(text)
        .case_insensitive(true)
        .size_limit(1 << 20)
        .build()
        .map_err(|_| "“regex” is not a regular expression that this server understands.".into())
}

// ---- SubDomain ----

pub(crate) fn add_subdomain(c: &Ctx) -> Handled {
    let (label, root) = (text(c, "domain")?, c.params.required("rootdomain")?);
    let op = Op::AddSubdomain {
        account: Some(c.user.into()),
        name: format!("{label}.{root}"),
        parent: Some(root.into()),
        docroot: c.params.text("dir").map(Into::into),
        canonical: c.params.flag("canoff")?.unwrap_or(true),
    };
    change(c, op)?;
    Ok(json!({}))
}

/// The complete name of a subdomain from a parameter, without dots in its label if the caller wants that.
fn subdomain_to_delete(c: &Ctx, parameter: &str) -> Result<String, Stop> {
    let domain = from_key(c.params.required(parameter)?);
    if c.params.flag("disallowdot")? != Some(true) {
        return Ok(domain);
    }
    // Only the label may lose its dots, not the domain that it belongs to.
    let a = account(c)?;
    let name = domain.to_ascii_lowercase();
    let parents = a.domains().into_iter().filter(|(k, ..)| *k != Kind::Sub).map(|(_, d, _)| d.to_owned());
    let parent = parents.filter(|p| name.ends_with(&format!(".{p}"))).max_by_key(String::len);
    Ok(match parent.and_then(|p| Some((p.clone(), name.strip_suffix(&p)?.to_owned()))) {
        Some((parent, label)) => format!("{}.{parent}", label.replace('.', "")),
        None => domain,
    })
}

pub(crate) fn delete_subdomain(c: &Ctx) -> Handled {
    let domain = subdomain_to_delete(c, "domain")?;
    let op = Op::Remove { account: Some(c.user.into()), domain, kind: Some(Kind::Sub), subdomain: None };
    change(c, op)?;
    c.notes.borrow_mut().push("The folder with the website's files is still there.".into());
    Ok(Value::Null)
}

pub(crate) fn change_docroot(c: &Ctx) -> Handled {
    let (domain, docroot) = (c.params.required("domain")?.into(), c.params.required("docroot")?.into());
    let done = change(c, Op::SetDocroot { account: c.user.into(), domain, docroot })?;
    Ok(json!({ "documentroot": done.docroot }))
}

fn list_subdomains(c: &Ctx) -> Handled {
    Ok(rows(c, Kind::Sub)?.into())
}

pub(crate) fn reserved(c: &Ctx) -> Handled {
    account(c)?;
    Ok(json!(RESERVED))
}

pub(crate) fn valid_regex(c: &Ctx) -> Handled {
    account(c)?;
    let label = "[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?";
    Ok(json!([format!(r"^(\*|{label}(\.{label})*|\*(\.{label})+)$")]))
}

// ---- AddonDomain ----

/// Undocumented what it would do. The checks of a new domain protect other customers, so they stay.
fn note_force(c: &Ctx) {
    if c.params.text("force").is_some_and(|v| v != "0") {
        c.warn("“force” had no effect: every new domain is checked.");
    }
}

pub(crate) fn add_addon_domain(c: &Ctx) -> Handled {
    if c.params.flag("create_temporary_domain")? == Some(true) {
        return Err("Temporary domains are not available yet.".into());
    }
    no_effect(c, "force", NO_FORCE)?;
    let a = account(c)?;
    let op = Op::AddAddon {
        account: c.user.into(),
        domain: c.params.required("newdomain")?.into(),
        subdomain: format!("{}.{}", text(c, "subdomain")?, main(&a)?.domain),
        docroot: c.params.text("dir").map(Into::into),
    };
    let done = change(c, op)?;
    note_force(c);
    Ok(json!({ "domain": done.domain }))
}

pub(crate) fn delete_addon_domain(c: &Ctx) -> Handled {
    no_effect(c, "disallowdot", "the subdomain must be named as it is.")?;
    let op = Op::Remove {
        account: Some(c.user.into()),
        domain: c.params.required("domain")?.into(),
        kind: Some(Kind::Addon),
        subdomain: Some(subdomain_to_delete(c, "subdomain")?),
    };
    change(c, op)?;
    Ok(Value::Null)
}

/// `docroot` would move the website too, by default to a folder with the new name. Here the files stay where they are.
pub(crate) fn rename_domain(c: &Ctx) -> Handled {
    let (domain, new) = (c.params.required("domain")?, c.params.required("new_domain")?);
    if c.params.text("docroot").is_some() {
        return Err("The website keeps its folder when its domain gets another name, so “docroot” cannot be given. \
                    SubDomain/changedocroot changes the folder."
            .into());
    }
    let op = Op::Rename { account: c.user.into(), domain: domain.into(), new: new.into() };
    let done = change(c, op)?;
    c.notes.borrow_mut().push(format!("The files stay in {}.", done.docroot));
    Ok(json!({ "message": format!("The domain {domain} is {} now.", done.domain) }))
}

fn list_addon_domains(c: &Ctx) -> Handled {
    Ok(rows(c, Kind::Addon)?.into())
}

// ---- Park ----

pub(crate) fn park(c: &Ctx) -> Handled {
    no_effect(c, "force", NO_FORCE)?;
    let on = match c.params.text("topdomain") {
        Some(_) => {
            // A label below the main domain, or a complete name.
            let (a, top) = (account(c)?, text(c, "topdomain")?);
            let main = &main(&a)?.domain;
            let known = a.websites.iter().any(|w| w.domain == top);
            Some(if known { top } else { format!("{top}.{main}") })
        }
        None => None,
    };
    change(c, Op::AddAlias { account: c.user.into(), domain: c.params.required("domain")?.into(), on })?;
    note_force(c);
    Ok(Value::Null)
}

pub(crate) fn unpark(c: &Ctx) -> Handled {
    let domain = c.params.required("domain")?.to_owned();
    let user = Some(c.user.to_owned());
    let op = match c.params.text("subdomain") {
        None => Op::Remove { account: user, domain, kind: Some(Kind::Alias), subdomain: None },
        Some(sub) => {
            // Like `deladdondomain`, but the subdomain stays, because this function only takes a name away.
            let a = account(c)?;
            let (key, main) = (from_key(sub), &main(&a)?.domain);
            let on = a.websites.iter().find(|w| w.aliases.contains(&domain)).map(|w| w.domain.as_str());
            if on != Some(key.as_str()) && on != Some(format!("{key}.{main}").as_str()) {
                return Err(format!("The domain “{domain}” does not belong to the subdomain “{sub}”.").into());
            }
            Op::Remove { account: user, domain, kind: Some(Kind::Addon), subdomain: None }
        }
    };
    change(c, op)?;
    Ok(Value::Null)
}

fn list_aliases(c: &Ctx) -> Handled {
    Ok(rows(c, Kind::Alias)?.into())
}

// ---- DomainLookup ----

pub(crate) fn base(a: &Account) -> Vec<String> {
    a.domains().into_iter().filter(|(k, ..)| *k != Kind::Sub).map(|(_, d, _)| d.to_owned()).collect()
}

pub(crate) fn count_base_domains(c: &Ctx) -> Handled {
    Ok(json!([{ "count": base(&account(c)?).len() }]))
}

fn base_domains(c: &Ctx) -> Handled {
    no_effect(c, "return_temporary_domain", NO_TEMPORARY)?;
    Ok(base(&account(c)?).into_iter().map(|d| json!({ "domain": d })).collect())
}

pub(crate) fn docroot(c: &Ctx) -> Handled {
    let a = account(c)?;
    let wanted = c.params.text("domain").map(str::to_ascii_lowercase).unwrap_or(main(&a)?.domain.clone());
    let all = a.domains();
    Ok(match all.iter().find(|(_, d, _)| *d == wanted) {
        Some((_, _, w)) => json!([{ "docroot": w.docroot, "reldocroot": relative(&a, w) }]),
        // Documented, instead of an error.
        None => json!([{ "docroot": format!("{}/public_html", a.home), "reldocroot": "public_html" }]),
    })
}

pub(crate) fn docroots(c: &Ctx) -> Handled {
    let a = account(c)?;
    Ok(a.domains().into_iter().map(|(_, d, w)| json!({ "domain": d, "docroot": w.docroot })).collect())
}

// ---- DomainInfo ----

fn primary_domain(c: &Ctx) -> Handled {
    c.params.flag("hide_temporary_domains")?;
    Ok(json!({ "primary_domain": main(&account(c)?)?.domain }))
}

/// Of the names that the default DNS zone has, only `www` leads to the website.
fn builtin_aliases(c: &Ctx) -> Handled {
    c.params.flag("hide_temporary_domains")?;
    Ok(json!([format!("www.{}", main(&account(c)?)?.domain)]))
}

fn list_domains(c: &Ctx) -> Handled {
    c.params.flag("hide_temporary_domains")?;
    let a = account(c)?;
    let all = a.domains();
    let of = |kind| all.iter().filter(|(k, ..)| *k == kind).map(|(_, d, _)| *d).collect::<Vec<_>>();
    let temporary: Map<String, Value> = all.iter().map(|(_, d, _)| (d.to_string(), json!(0))).collect();
    Ok(json!({
        "main_domain": main(&a)?.domain, "addon_domains": of(Kind::Addon), "parked_domains": of(Kind::Alias),
        "sub_domains": of(Kind::Sub), "is_temporary": temporary,
    }))
}

/// What the web server's configuration says about a domain. The documentation
/// says that answers may lack some values: those that need CGI folders,
/// mod_userdir or suPHP, which this server does not have, are missing.
fn site(c: &Ctx, a: &Account, kind: Kind, domain: &str, w: &Website, status: bool) -> Value {
    // An addon domain is another name of its subdomain, which is the server name.
    let own = |d: &str| if is_wildcard(d) { vec![d.to_owned()] } else { vec![d.to_owned(), format!("www.{d}")] };
    let names: Vec<String> = std::iter::once(&w.domain).chain(&w.aliases).flat_map(|d| own(d)).collect();
    let aliases: Vec<&str> = names.iter().map(String::as_str).filter(|n| *n != w.domain).collect();
    let mut row = json!({
        "domain": domain, "servername": w.domain, "serveralias": aliases.join(" "), "documentroot": w.docroot,
        "homedir": a.home, "ip": a.ip, "user": a.user, "group": a.user, "owner": a.owner,
        "serveradmin": a.contact_email, "hascgi": 0, "usecanonicalname": if w.canonical { "On" } else { "Off" },
        "type": match kind {
            Kind::Main => "main_domain",
            Kind::Addon => "addon_domain",
            Kind::Sub => "sub_domain",
            // Documented as plural in one function and singular in the other, which has no aliases.
            Kind::Alias => "parked_domains",
        },
    });
    if kind != Kind::Main || c.params.text("domain").is_some() {
        row["is_temporary"] = json!(0);
    }
    if status {
        row["all_aliases_valid"] = json!(w.trusted as u8);
        row["can_https_redirect"] = json!(w.trusted as u8);
        row["is_https_redirecting"] = json!(https_only(a, domain) as u8);
    }
    row
}

fn domains_data(c: &Ctx) -> Handled {
    c.params.flag("hide_temporary_domains")?;
    let status = c.params.flag("return_https_redirects_status")? == Some(true);
    let a = account(c)?;
    let of = |wanted: &[Kind]| -> Vec<Value> {
        let all = a.domains().into_iter().filter(|(k, ..)| wanted.contains(k));
        all.map(|(k, d, w)| {
            let mut row = site(c, &a, k, d, w, status);
            row["ipv6"] = json!(a.ipv6.map(|v6| v6.to_string()).unwrap_or_default());
            row
        })
        .collect()
    };
    match c.params.text("format") {
        // The main domain is documented as a list too.
        None | Some("hash") => Ok(json!({
            "main_domain": of(&[Kind::Main]), "addon_domains": of(&[Kind::Addon]),
            "parked_domains": of(&[Kind::Alias]), "sub_domains": of(&[Kind::Sub]),
        })),
        Some("list") => Ok(of(&[Kind::Main, Kind::Addon, Kind::Alias, Kind::Sub]).into()),
        Some(_) => Err("“format” must be “hash” or “list”.".into()),
    }
}

fn single_domain_data(c: &Ctx) -> Handled {
    c.params.flag("hide_temporary_domains")?;
    let status = c.params.flag("return_https_redirect_status")? == Some(true);
    let (a, wanted) = (account(c)?, c.params.required("domain")?.to_ascii_lowercase());
    let all = a.domains();
    match all.iter().find(|(_, d, _)| *d == wanted) {
        Some((Kind::Alias, ..)) => Err("This function does not describe aliases. Use “domains_data”.".into()),
        Some((kind, domain, w)) => {
            let mut row = site(c, &a, *kind, domain, w, status);
            row["port"] = json!(80);
            row["phpopenbasedirprotect"] = json!(1);
            Ok(row)
        }
        None => Err(format!("The account has no domain “{wanted}”.").into()),
    }
}

// ---- Mime ----

fn add_redirect(c: &Ctx) -> Handled {
    let p = c.params;
    let path = p.text("src").unwrap_or("/");
    let redirect = Redirect {
        domain: p.required("domain")?.into(),
        www: match p.text("redirect_www") {
            None | Some("0") => Www::Both,
            Some("1") => Www::Without,
            Some("2") => Www::Only,
            Some(_) => return Err("“redirect_www” must be 0, 1 or 2.".into()),
        },
        path: if path.starts_with('/') { path.into() } else { format!("/{path}") },
        target: p.required("redirect")?.into(),
        wildcard: p.flag("redirect_wildcard")?.unwrap_or(false),
        permanent: match p.text("type") {
            None | Some("permanent") => true,
            Some("temp") => false,
            Some(_) => return Err("“type” must be “permanent” or “temp”.".into()),
        },
    };
    change(c, Op::AddRedirect { account: c.user.into(), redirect })?;
    Ok(json!({}))
}

fn delete_redirect(c: &Ctx) -> Handled {
    let p = c.params;
    if p.text("args").is_some() || p.text("docroot").is_some() {
        return Err(
            "“args” and “docroot” are for redirects in .htaccess files, which this function does not change.".into()
        );
    }
    let path = p.text("src").unwrap_or("/");
    let path = if path.starts_with('/') { path.into() } else { format!("/{path}") };
    let op = Op::RemoveRedirect { account: c.user.into(), domain: p.required("domain")?.into(), path };
    change(c, op)?;
    Ok(json!({}))
}

fn get_redirect(c: &Ctx) -> Handled {
    let (a, wanted) = (account(c)?, c.params.required("domain")?.to_ascii_lowercase());
    if !a.domains().iter().any(|(_, d, _)| *d == wanted) {
        return Err(format!("The account has no domain “{wanted}”.").into());
    }
    let to = redirect_of(&a, &wanted);
    Ok(json!({ "redirection_enabled": to.is_some() as u8, "url": to.unwrap_or_default() }))
}

/// Redirects that a customer wrote into .htaccess files are not among these.
fn list_redirects(c: &Ctx) -> Handled {
    let a = account(c)?;
    let filter = c.params.text("regex").map(pattern).transpose()?;
    let destination = c.params.text("destination");
    let all = a.domains();
    let mut out = Vec::new();
    for r in &a.redirects {
        if destination.is_some_and(|d| d != r.target) || filter.as_ref().is_some_and(|f| !f.is_match(&r.path)) {
            continue;
        }
        let docroot = all.iter().find(|(_, d, _)| *d == r.domain).map(|(_, _, w)| w.docroot.as_str());
        let text = |on: bool| if on { "checked" } else { "" };
        out.push(json!({
            // Documented as always “ALL”, but each redirect here is for one domain.
            "displaydomain": r.domain, "domain": r.domain, "urldomain": r.domain, "docroot": docroot,
            "source": r.path, "sourceurl": r.path, "displaysourceurl": r.path,
            "destination": r.target, "targeturl": r.target, "kind": "rewrite", "opts": "L",
            "statuscode": if r.permanent { "301" } else { "302" },
            "type": if r.permanent { "permanent" } else { "temporary" },
            "matchwww": (r.www == Www::Both) as u8, "matchwww_text": text(r.www == Www::Both),
            "wildcard": r.wildcard as u8, "wildcard_text": text(r.wildcard),
        }));
    }
    Ok(out.into())
}
