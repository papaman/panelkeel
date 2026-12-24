//! The files of the screens, compiled into the program, and their texts.

use crate::functions;
use axum::{
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde_json::Value;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::LazyLock;

macro_rules! files {
    ($($name:literal),* $(,)?) => { &[$(($name, include_str!(concat!("../ui/", $name)))),*] };
}

/// Every file that a browser may load. Anything else does not exist.
pub const FILES: &[(&str, &str)] = files![
    "webmail/calendar-sharing.js",
    "webmail/calendars.js",
    "webmail/contacts.js",
    "webmail/devices.js",
    "webmail/disk-usage.js",
    "webmail/filters.js",
    "webmail/forwarders.js",
    "webmail/home.js",
    "webmail/mail-delivery.js",
    "webmail/mailing-list.js",
    "webmail/mailing-lists.js",
    "webmail/password.js",
    "webmail/preferences.js",
    "webmail/responders.js",
    "webmail/spam.js",
    "webmail/two-factor.js",
    "webmail/unknown-senders.js",
    "customer/apps.js",
    "customer/backups.js",
    "customer/blocked-visitors.js",
    "customer/certificates.js",
    "customer/cron.js",
    "customer/error-pages.js",
    "customer/compression.js",
    "customer/file-types.js",
    "customer/encryption.js",
    "customer/images.js",
    "customer/disk-usage.js",
    "customer/preferences.js",
    "customer/folders.js",
    "customer/calendar-sharing.js",
    "customer/calendars.js",
    "customer/ftp.js",
    "customer/team.js",
    "customer/team-history.js",
    "customer/team-user.js",
    "customer/users.js",
    "customer/web-disk.js",
    "server/linked-servers.js",
    "server/server-group.js",
    "server/server-profile.js",
    "server/web-disk.js",
    "customer/ssh-keys.js",
    "customer/terminal.js",
    "customer/track-dns.js",
    "customer/html-editor.js",
    "customer/api-shell.js",
    "customer/php-packages.js",
    "customer/perl-modules.js",
    "customer/repository-history.js",
    "customer/leech-protection.js",
    "customer/public-ftp.js",
    "customer/ftp-connections.js",
    "customer/stored-certificates.js",
    "customer/databases.js",
    "customer/dnssec.js",
    "customer/domains.js",
    "customer/dynamic-dns.js",
    "customer/edit-file.js",
    "customer/files.js",
    "customer/filters.js",
    "customer/forwarders.js",
    "customer/greylisting.js",
    "customer/home.js",
    "customer/logs.js",
    "customer/modsecurity.js",
    "customer/mail-records.js",
    "customer/mail-routing.js",
    "customer/mailboxes.js",
    "customer/import-addresses.js",
    "customer/mail-archives.js",
    "customer/mail-delivery.js",
    "customer/mailing-list.js",
    "customer/mailing-lists.js",
    "customer/password.js",
    "customer/php.js",
    "customer/postgresql.js",
    "customer/remote-databases.js",
    "customer/repositories.js",
    "customer/web-app.js",
    "customer/web-apps.js",
    "customer/responders.js",
    "customer/site-settings.js",
    "customer/spam.js",
    "customer/statistics.js",
    "customer/tokens.js",
    "customer/two-factor.js",
    "customer/connected-sign-ins.js",
    "server/external-sign-in.js",
    "server/plugin-file.js",
    "shared/file.js",
    "shared/file-text.js",
    "shared/html.js",
    "customer/unknown-mailbox.js",
    "customer/unknown-senders.js",
    "customer/virus-scanner.js",
    "customer/website-backups.js",
    "customer/wordpress.js",
    "customer/zones.js",
    "icon.svg",
    "icons.svg",
    "kit/api.js",
    "kit/api-shell.js",
    "kit/dialog.js",
    "kit/dom.js",
    "kit/form.js",
    "kit/gauge.js",
    "kit/jobs.js",
    "kit/overview.js",
    "kit/qr.js",
    "kit/screen.js",
    "kit/shell.js",
    "kit/table.js",
    "kit/vt.js",
    "panel.css",
    "server/web-apps.js",
    "server/account.js",
    "server/accounts.js",
    "server/addresses.js",
    "server/ipv6.js",
    "server/backup-accounts.js",
    "server/backup-destinations.js",
    "server/backup-restore.js",
    "server/backup-settings.js",
    "server/bandwidth.js",
    "server/certificates.js",
    "server/closed-pages.js",
    "server/create-certificate.js",
    "server/stored-certificates.js",
    "server/certificate-settings.js",
    "server/service-certificates.js",
    "server/convert-domain.js",
    "server/create-account.js",
    "server/database-queries.js",
    "server/database-server.js",
    "server/database-servers.js",
    "server/database-version.js",
    "server/databases.js",
    "server/demo-accounts.js",
    "server/disk-limits.js",
    "server/dns-partners.js",
    "server/dns-tools.js",
    "server/domains.js",
    "server/features.js",
    "server/forced-passwords.js",
    "server/greylisting.js",
    "server/health.js",
    "server/home-folders.js",
    "server/home.js",
    "server/hooks.js",
    "server/letters.js",
    "server/log-downloads.js",
    "server/log.js",
    "server/login-protection.js",
    "server/look.js",
    "server/mail-accounts.js",
    "server/mail-queue.js",
    "server/mail-blocking.js",
    "server/mail-delivery.js",
    "server/mail-routing.js",
    "server/mail-server.js",
    "server/mail-statistics.js",
    "server/mail-records.js",
    "server/many-accounts.js",
    "server/messages.js",
    "server/modsecurity.js",
    "server/name-servers.js",
    "server/news.js",
    "server/packages.js",
    "server/password-strength.js",
    "server/php-versions.js",
    "server/php.js",
    "server/plugins.js",
    "server/port-access.js",
    "server/privilege-lists.js",
    "server/reseller.js",
    "server/resellers.js",
    "server/restore-files.js",
    "server/root-password.js",
    "server/security-advice.js",
    "server/server-protection.js",
    "server/services.js",
    "server/settings.js",
    "server/setup.js",
    "server/shells.js",
    "server/software.js",
    "server/tokens.js",
    "server/transfer.js",
    "server/transfers.js",
    "server/two-factor.js",
    "server/updates.js",
    "server/viruses.js",
    "server/web-server.js",
    "server/zone-templates.js",
    "server/zones.js",
    "shared/backups.js",
    "shared/certificates.js",
    "shared/database-check.js",
    "shared/database-links.js",
    "shared/deliveries.js",
    "shared/dnssec.js",
    "shared/domain-choice.js",
    "shared/features.js",
    "shared/lost-files.js",
    "shared/mail-records.js",
    "shared/mail.js",
    "shared/mailbox.js",
    "shared/many.js",
    "shared/open-panel.js",
    "shared/open-tab.js",
    "shared/php-settings.js",
    "shared/privileges.js",
    "shared/shells.js",
    "shared/software.js",
    "shared/tokens.js",
    "shared/transfers.js",
    "shared/two-factor.js",
    "shared/user-name.js",
    "shared/websites.js",
    "shared/zone-choice.js",
    "shared/zone-editor.js",
];

const ENGLISH: &str = include_str!("../ui/text/en.json");

static TEXTS: LazyLock<Value> = LazyLock::new(|| serde_json::from_str(ENGLISH).unwrap_or_default());

/// Changes with every change of a file, so that browsers may keep files for good.
static VERSION: LazyLock<String> = LazyLock::new(|| {
    let mut hasher = DefaultHasher::new();
    (FILES, ENGLISH, &*functions::CUSTOMER, &*functions::SERVER).hash(&mut hasher);
    format!("{:016x}", hasher.finish())
});

/// A text by its key, such as `customer.zones.name`. A missing one shows its key.
pub fn text(key: &str) -> &str {
    key.split('.').try_fold(&*TEXTS, |v, part| v.get(part)).and_then(Value::as_str).unwrap_or(key)
}

/// Where a file is, for links in pages. Modules import each other relative to it.
pub fn address(name: &str) -> String {
    format!("/assets/{}/{name}", *VERSION)
}

pub fn serve(version: &str, name: &str) -> Response {
    let body = match name {
        "text.js" => Some(format!("export default {ENGLISH};\n")),
        "customer-functions.js" => Some(functions::CUSTOMER.clone()),
        "server-functions.js" => Some(functions::SERVER.clone()),
        _ => FILES.iter().find(|(n, _)| *n == name).map(|(_, text)| (*text).to_owned()),
    };
    let Some(body) = body.filter(|_| version == *VERSION) else { return StatusCode::NOT_FOUND.into_response() };
    let kind = match name.rsplit_once('.') {
        Some((_, "js")) => "text/javascript; charset=utf-8",
        Some((_, "css")) => "text/css; charset=utf-8",
        _ => "image/svg+xml",
    };
    let mut response = ([(header::CONTENT_TYPE, kind)], body).into_response();
    let forever = HeaderValue::from_static("public, max-age=31536000, immutable");
    response.headers_mut().insert(header::CACHE_CONTROL, forever);
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screens;
    use panelkeel_proto::session::Service;
    use std::collections::BTreeSet;

    fn keys(value: &Value, at: &str, out: &mut BTreeSet<String>) {
        match value {
            Value::Object(o) => o.iter().for_each(|(k, v)| {
                let at = if at.is_empty() { k.clone() } else { format!("{at}.{k}") };
                keys(v, &at, out);
            }),
            Value::String(s) => {
                assert!(!s.trim().is_empty() && !s.contains(['<', '>']), "{at}: texts are plain");
                out.insert(at.into());
            }
            _ => panic!("{at}: only texts and groups of texts"),
        }
    }

    fn catalogue() -> BTreeSet<String> {
        let mut all = BTreeSet::new();
        keys(&serde_json::from_str(ENGLISH).unwrap(), "", &mut all);
        all
    }

    /// The strings that follow `call`, such as `t("`.
    fn quoted<'a>(code: &'a str, call: &'a str) -> impl Iterator<Item = &'a str> {
        code.match_indices(call).filter_map(|(at, _)| {
            let before = code[..at].chars().next_back();
            let own = !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
            own.then(|| code[at + call.len()..].split('"').next().unwrap_or_default())
        })
    }

    #[test]
    fn every_text_exists() {
        let all = catalogue();
        for (name, code) in FILES {
            for literal in code.split('"').skip(1).step_by(2) {
                let mut parts = literal.split('.');
                let group = parts.next().unwrap_or_default();
                let key = parts.clone().count() > 0
                    && literal.bytes().all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
                    && all.iter().any(|k| k.starts_with(&format!("{group}.")));
                // The base of a plural is checked below.
                if key && !all.contains(&format!("{literal}.other")) {
                    assert!(all.contains(literal), "{name}: no text for {literal}");
                }
            }
            for key in quoted(code, "many(\"") {
                for form in ["one", "other"] {
                    assert!(all.contains(&format!("{key}.{form}")), "{name}: no text for {key}.{form}");
                }
            }
        }
        for service in [Service::Customer, Service::Admin, Service::Mail] {
            for s in screens::all(service) {
                assert!(all.contains(&format!("groups.{}", s.group)), "{}", s.group);
                let mut wanted = vec!["name", "about"];
                if s.within.is_none() {
                    wanted.push("words");
                }
                for part in wanted {
                    let key = format!("{}.{}.{part}", screens::folder(service), s.path);
                    assert!(all.contains(&key), "no text for {key}");
                }
                let module = format!("{}/{}.js", screens::folder(service), s.path);
                assert!(FILES.iter().any(|(n, _)| *n == module), "{module} is missing");
                let (_, icons) = FILES.iter().find(|(n, _)| *n == "icons.svg").unwrap();
                assert!(s.within.is_some() || icons.contains(&format!("id=\"{}\"", s.path)), "no icon for {}", s.path);
            }
        }
    }

    #[test]
    fn every_text_is_used() {
        let mut code: String = FILES.iter().map(|(_, c)| *c).collect();
        code += include_str!("pages.rs");
        code += include_str!("site.rs");
        code += include_str!("webmail.rs");
        code += include_str!("external.rs");
        code += include_str!("tools.rs");
        let shown: BTreeSet<String> = catalogue()
            .into_iter()
            .filter(|k| {
                let parent = k.rsplit_once('.').map_or("", |(p, _)| p);
                // Built from a name: the screens' own texts, groups, privileges, plural forms.
                let built = [
                    "groups.",
                    "privileges.",
                    "events.",
                    "settings.",
                    "mailoptions.",
                    "autossl.",
                    "zones.fields.",
                    "zones.types.",
                    "server.packages.limits.",
                    "customer.unknown-mailbox.actions.",
                    "customer.unknown-mailbox.allowlist",
                    "customer.unknown-mailbox.blocklist",
                    "customer.unknown-mailbox.done.",
                    "customer.unknown-mailbox.ignorelist",
                    "customer.unknown-mailbox.templates.",
                    "customer.virus-scanner.areas.",
                    "customer.virus-scanner.states.",
                    "server.greylisting.times.",
                    "server.linked-servers.stage.",
                    "server.modsecurity.problems.",
                    "server.port-access.actions.",
                    "server.port-access.services.",
                    "server.security-advice.levels.",
                    "server.server-protection.parts.",
                ]
                .iter()
                .any(|p| k.starts_with(p))
                    || [".name", ".about", ".words"].iter().any(|e| k.ends_with(e)) && k.matches('.').count() == 2;
                !built && !code.contains(&format!("\"{k}\"")) && !code.contains(&format!("\"{parent}\""))
            })
            .collect();
        assert!(shown.is_empty(), "not used anywhere: {shown:?}");
    }

    /// Data must stay data. Browsers with Trusted Types enforce this as well.
    #[test]
    fn modules_cannot_turn_text_into_markup_or_keep_secrets() {
        for (name, code) in FILES.iter().filter(|(n, _)| n.ends_with(".js")) {
            for bad in [
                "innerHTML",
                "outerHTML",
                "insertAdjacentHTML",
                "createContextualFragment",
                "DOMParser",
                "document.write",
                "eval(",
                "new Function",
                "srcdoc",
                "javascript:",
                "localStorage",
                "sessionStorage",
                "indexedDB",
                "document.cookie",
                "console.",
                "http://",
            ] {
                assert!(!code.contains(bad), "{name} contains {bad}");
            }
        }
        for (name, code) in FILES {
            assert!(!code.contains("url(") && !code.contains("@import"), "{name} loads something");
        }
    }

    /// The screen for API tokens explains each privilege that something here asks for.
    #[test]
    fn privileges_in_use_are_explained() {
        let all = catalogue();
        let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/../broker/src");
        for file in std::fs::read_dir(folder).unwrap() {
            let path = file.unwrap().path();
            let Ok(code) = std::fs::read_to_string(&path) else { continue };
            for name in quoted(&code.replace("caller.need(", " need("), "need(\"") {
                assert!(all.contains(&format!("privileges.{name}")), "{path:?}: no text for the privilege {name}");
            }
        }
    }

    #[test]
    fn files_are_found_only_under_their_version() {
        assert_eq!(serve(&VERSION, "panel.css").status(), 200);
        assert_eq!(serve(&VERSION, "text.js").status(), 200);
        for (version, name) in [("0", "panel.css"), (&*VERSION, "text/en.json"), (&*VERSION, "../src/main.rs")] {
            assert_eq!(serve(version, name).status(), 404, "{name}");
        }
    }
}
