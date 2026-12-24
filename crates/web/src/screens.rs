//! The list of screens. A screen is one row here, one module in `ui/`, and its
//! texts in `ui/text/en.json`. The menu and the overview come from this list,
//! so they never show a tool that does not exist.

use panelkeel_proto::session::Service;
use std::collections::BTreeSet;

pub struct Screen {
    /// The last part of the address, the name of the module, and the key of the texts.
    pub path: &'static str,
    /// A key under `groups` in the texts, in the order of the menu.
    pub group: &'static str,
    /// Set for a screen that is opened from another one: that one's path. It is not in the menu.
    pub within: Option<&'static str>,
    /// One of these is enough: privileges on the server's side, features on the customer's.
    /// Empty means everybody. This only hides what would not work; the broker decides.
    pub needs: &'static [&'static str],
}

impl Screen {
    /// `may` holds what the person has.
    pub fn is_open(&self, may: &BTreeSet<String>) -> bool {
        self.needs.is_empty() || may.contains("all") || self.needs.iter().any(|n| may.contains(*n))
    }
}

/// Not a feature: what `site.rs` adds for those who may restore the files of a website.
pub const WHOLE_WEBSITES: &str = "whole-websites";

const fn tool(path: &'static str, group: &'static str, needs: &'static [&'static str]) -> Screen {
    Screen { path, group, within: None, needs }
}

const CUSTOMER: &[Screen] = &[
    tool("domains", "domains", &["addondomains", "subdomains", "parkeddomains", "redirects"]),
    tool("zones", "domains", &["zoneedit"]),
    tool("dynamic-dns", "domains", &["dynamicdns"]),
    tool("dnssec", "domains", &["zoneedit"]),
    tool("php", "websites", &["multiphp", "multiphp_ini_editor"]),
    tool("site-settings", "websites", &["hotlink"]),
    tool("statistics", "websites", &["awstats", "bandwidth"]),
    tool("error-pages", "websites", &["filemanager"]),
    tool("file-types", "websites", &["mime", "handlers"]),
    tool("compression", "websites", &["optimizewebsite"]),
    tool("logs", "websites", &["lastvisits", "errlog", "rawlog"]),
    tool("mailboxes", "email", &["popaccts"]),
    tool("forwarders", "email", &["forwarders", "defaultaddress", "emaildomainfwd"]),
    tool("responders", "email", &["autoresponders"]),
    tool("filters", "email", &["blockers"]),
    tool("spam", "email", &["spamassassin", "spambox"]),
    tool("greylisting", "email", &["greylist"]),
    tool("unknown-senders", "email", &["boxtrapper"]),
    Screen { path: "unknown-mailbox", group: "email", within: Some("unknown-senders"), needs: &["boxtrapper"] },
    tool("mailing-lists", "email", &["lists"]),
    Screen { path: "mailing-list", group: "email", within: Some("mailing-lists"), needs: &["lists"] },
    tool("mail-records", "email", &["emailauth"]),
    tool("mail-routing", "email", &["changemx"]),
    tool("mail-delivery", "email", &["emailtrace"]),
    tool("import-addresses", "email", &["popaccts", "forwarders"]),
    tool("mail-archives", "email", &["emailarchive"]),
    tool("calendars", "email", &["caldavcarddav"]),
    tool("calendar-sharing", "email", &["caldavcarddav"]),
    tool("files", "files", &["filemanager"]),
    Screen { path: "edit-file", group: "files", within: Some("files"), needs: &["filemanager"] },
    Screen { path: "html-editor", group: "files", within: Some("files"), needs: &["filemanager"] },
    tool("ftp", "files", &["ftpaccts"]),
    tool("ftp-connections", "files", &["ftpaccts"]),
    tool("public-ftp", "files", &["anonftp"]),
    tool("disk-usage", "files", &["diskusageviewer"]),
    tool("images", "files", &["cpanelpro_images"]),
    tool("folders", "files", &["webprotect", "indexmanager"]),
    tool("databases", "databases", &["mysql"]),
    tool("postgresql", "databases", &["postgres"]),
    tool("remote-databases", "databases", &["remotemysql"]),
    tool("wordpress", "software", &["wordpress"]),
    tool("repositories", "software", &["version_control"]),
    Screen { path: "repository-history", group: "software", within: Some("repositories"), needs: &["version_control"] },
    tool("web-apps", "software", &["webapp"]),
    Screen { path: "web-app", group: "software", within: Some("web-apps"), needs: &["webapp"] },
    tool("apps", "software", &["passengerapps"]),
    tool("perl-modules", "software", &["modules-perl"]),
    tool("php-packages", "software", &["modules-php-pear"]),
    tool("web-disk", "files", &["webdisk"]),
    tool("backups", "files", &["backup"]),
    tool("website-backups", "files", &[WHOLE_WEBSITES]),
    tool("certificates", "security", &["sslinstall", "autossl"]),
    tool("stored-certificates", "security", &["sslmanager"]),
    tool("encryption", "security", &["pgp"]),
    tool("ssh-keys", "security", &["ssh"]),
    tool("tokens", "security", &["apitokens"]),
    tool("two-factor", "security", &["twofactorauth"]),
    tool("connected-sign-ins", "security", &[]),
    tool("blocked-visitors", "security", &["ipdeny"]),
    tool("leech-protection", "security", &["leechprotect"]),
    tool("modsecurity", "security", &["modsecurity"]),
    tool("virus-scanner", "security", &["clamavconnector_scan"]),
    tool("cron", "advanced", &["cron"]),
    tool("track-dns", "advanced", &["nettools"]),
    tool("terminal", "advanced", &["ssh"]),
    tool("api-shell", "advanced", &["api_shell"]),
    tool("password", "preferences", &["password"]),
    tool("preferences", "preferences", &["updatecontact", "setlang"]),
    tool("users", "preferences", &["user_manager"]),
    tool("team", "preferences", &["team_manager"]),
    Screen { path: "team-user", group: "preferences", within: Some("team"), needs: &["team_manager"] },
    Screen { path: "team-history", group: "preferences", within: Some("team"), needs: &["team_manager"] },
];

const SERVER: &[Screen] = &[
    tool("setup", "server", &["all"]),
    tool("accounts", "accounts", &["list-accts"]),
    tool("create-account", "accounts", &["create-acct"]),
    tool("transfers", "accounts", &["all"]),
    Screen { path: "transfer", group: "accounts", within: Some("transfers"), needs: &["all"] },
    Screen { path: "account", group: "accounts", within: Some("accounts"), needs: &["acct-summary"] },
    tool("domains", "accounts", &["list-accts"]),
    tool("convert-domain", "accounts", &["rearrange-accts"]),
    tool("packages", "accounts", &["list-pkgs", "edit-pkg"]),
    tool("features", "accounts", &["add-pkg"]),
    tool("many-accounts", "accounts", &["edit-account", "upgrade-account"]),
    tool("shells", "accounts", &["allow-shell"]),
    tool("forced-passwords", "accounts", &["passwd"]),
    tool("demo-accounts", "accounts", &["demo-setup"]),
    tool("disk-limits", "accounts", &["quota"]),
    tool("home-folders", "accounts", &["all"]),
    tool("resellers", "accounts", &["all"]),
    tool("privilege-lists", "accounts", &["all"]),
    Screen { path: "reseller", group: "accounts", within: Some("resellers"), needs: &["all"] },
    tool("bandwidth", "accounts", &["show-bandwidth"]),
    tool("letters", "accounts", &["all"]),
    tool("news", "accounts", &["news"]),
    tool("look", "accounts", &["manage-styles", "public-contact"]),
    tool("php", "websites", &["all"]),
    tool("php-versions", "websites", &["all"]),
    tool("web-server", "websites", &["all"]),
    tool("web-apps", "websites", &["all"]),
    tool("closed-pages", "websites", &["manage-styles"]),
    tool("log-downloads", "websites", &["list-accts"]),
    tool("zones", "dns", &["manage-dns-records"]),
    tool("name-servers", "dns", &["all"]),
    tool("dns-tools", "dns", &["all"]),
    tool("zone-templates", "dns", &["all"]),
    tool("dns-partners", "dns", &["all"]),
    tool("mail-server", "email", &["all"]),
    tool("mail-queue", "email", &["all"]),
    tool("mail-delivery", "email", &["list-accts"]),
    tool("mail-statistics", "email", &["list-accts"]),
    tool("mail-blocking", "email", &["all"]),
    tool("mail-routing", "email", &["all"]),
    tool("mail-accounts", "email", &["all"]),
    tool("mail-records", "email", &["all"]),
    tool("greylisting", "email", &["all"]),
    tool("databases", "databases", &["all"]),
    tool("database-server", "databases", &["all"]),
    tool("database-servers", "databases", &["all"]),
    tool("database-version", "databases", &["all"]),
    tool("database-queries", "databases", &["all"]),
    tool("certificates", "certificates", &["ssl-info", "ssl"]),
    tool("create-certificate", "certificates", &["ssl-gencrt"]),
    tool("stored-certificates", "certificates", &["all"]),
    tool("service-certificates", "certificates", &["all"]),
    tool("certificate-settings", "certificates", &["all"]),
    tool("backup-settings", "backups", &["all"]),
    tool("backup-destinations", "backups", &["all"]),
    tool("backup-accounts", "backups", &["all"]),
    tool("backup-restore", "backups", &["all"]),
    tool("restore-files", "backups", &["all"]),
    tool("services", "server", &["status"]),
    tool("health", "server", &["all"]),
    tool("addresses", "server", &["all"]),
    tool("ipv6", "server", &["all"]),
    tool("messages", "server", &["all"]),
    tool("web-disk", "server", &["all"]),
    tool("settings", "server", &["all"]),
    tool("updates", "server", &["all"]),
    tool("software", "server", &["all"]),
    tool("log", "server", &["all"]),
    tool("server-profile", "server", &["all"]),
    tool("linked-servers", "server", &["all"]),
    tool("server-group", "server", &["all"]),
    tool("tokens", "access", &["manage-api-tokens"]),
    tool("security-advice", "security", &["all"]),
    tool("login-protection", "security", &["all"]),
    tool("two-factor", "security", &[]),
    tool("external-sign-in", "security", &["all", "manage-oidc"]),
    tool("password-strength", "security", &["all"]),
    tool("root-password", "security", &["all"]),
    tool("modsecurity", "security", &["all"]),
    tool("viruses", "security", &["all"]),
    tool("server-protection", "security", &["all"]),
    tool("port-access", "security", &["all"]),
    tool("hooks", "plugins", &["all"]),
    tool("plugins", "plugins", &["all"]),
    tool("plugin-file", "plugins", &["all"]),
];

/// Not a feature: a mailbox with a password of its own, unlike the account's main one.
pub const OWN_MAILBOX: &str = "own-mailbox";
/// Not a feature: calendars, for such a mailbox.
pub const SHARED_CALENDARS: &str = "shared-calendars";

/// What stays of an account's features for the owner of one of its mailboxes. The account's main
/// mailbox is the account itself for most of these, so they stay in the account's own tools.
pub fn in_webmail(features: BTreeSet<String>, login: &str, has_lists: bool) -> BTreeSet<String> {
    if !login.contains('@') {
        return features.into_iter().filter(|f| ["boxtrapper", "caldavcarddav"].contains(&f.as_str())).collect();
    }
    let mut may = features;
    if !has_lists {
        may.remove("lists");
    }
    if may.contains("caldavcarddav") {
        may.insert(SHARED_CALENDARS.into());
    }
    may.insert(OWN_MAILBOX.into());
    may
}

const WEBMAIL: &[Screen] = &[
    tool("responders", "email", &["autoresponders"]),
    tool("filters", "email", &["blockers"]),
    tool("forwarders", "email", &["forwarders"]),
    tool("spam", "email", &["spamassassin"]),
    tool("unknown-senders", "email", &["boxtrapper"]),
    tool("mail-delivery", "email", &["emailtrace"]),
    tool("mailing-lists", "email", &["lists"]),
    Screen { path: "mailing-list", group: "email", within: Some("mailing-lists"), needs: &["lists"] },
    tool("calendars", "calendars", &["caldavcarddav"]),
    tool("calendar-sharing", "calendars", &[SHARED_CALENDARS]),
    tool("password", "security", &[OWN_MAILBOX]),
    tool("two-factor", "security", &[OWN_MAILBOX]),
    tool("contacts", "security", &[OWN_MAILBOX]),
    tool("devices", "preferences", &[]),
    tool("disk-usage", "preferences", &[]),
    tool("preferences", "preferences", &[]),
];

pub fn all(service: Service) -> &'static [Screen] {
    match service {
        Service::Customer => CUSTOMER,
        Service::Admin => SERVER,
        Service::Mail => WEBMAIL,
    }
}

/// The folder of the service's modules, and the first part of the texts' keys.
pub fn folder(service: Service) -> &'static str {
    match service {
        Service::Customer => "customer",
        Service::Admin => "server",
        Service::Mail => "webmail",
    }
}

/// The menu: each group with the tools that the person may use.
pub fn groups(service: Service, may: &BTreeSet<String>) -> Vec<(&'static str, Vec<&'static Screen>)> {
    let mut out: Vec<(&str, Vec<&Screen>)> = vec![];
    for screen in all(service).iter().filter(|s| s.within.is_none() && s.is_open(may)) {
        match out.iter_mut().find(|(g, _)| *g == screen.group) {
            Some((_, tools)) => tools.push(screen),
            None => out.push((screen.group, vec![screen])),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_main_mailbox_has_few_screens_of_its_own() {
        let features = || ["blockers", "lists", "caldavcarddav", "boxtrapper"].map(String::from).into();
        let shown = |login, has_lists| -> Vec<&str> {
            let may = in_webmail(features(), login, has_lists);
            groups(Service::Mail, &may).into_iter().flat_map(|(_, all)| all).map(|s| s.path).collect()
        };
        assert_eq!(shown("alice", true), ["unknown-senders", "calendars", "devices", "disk-usage", "preferences"]);
        let own = shown("ann@alice.example", true);
        assert!(["filters", "mailing-lists", "calendar-sharing", "password"].iter().all(|p| own.contains(p)));
        assert!(!own.contains(&"forwarders"), "only what the account has");
        assert!(!shown("ann@alice.example", false).contains(&"mailing-lists"));
    }
}
