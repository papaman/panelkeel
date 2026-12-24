//! Documented settings that cannot be changed here, and why.
//!
//! Some describe what this server always does: they can be read, and set to the value that they have. The others
//! have nothing to act on. A caller learns that, and does not believe that they had an effect.
//!
//! What is in neither list and in no part's own is not built yet, or not known at all.

use panelkeel_proto::Failure;
use panelkeel_proto::settings::{Kind, Module, Reply, Setting};

#[derive(Clone, Copy)]
pub(super) struct Fixed {
    pub name: &'static str,
    pub value: &'static str,
    why: &'static str,
}

impl Fixed {
    pub fn describe(&self) -> Setting {
        Setting {
            module: Module::Main,
            key: self.name.into(),
            part: "fixed".into(),
            kind: Kind::Choice(vec![self.value.into()]),
            default: self.value.into(),
            value: self.value.into(),
        }
    }

    pub fn refuse(&self) -> Result<Reply, Failure> {
        let Self { name, value, why } = self;
        Err(Failure::Rejected(format!("“{name}” is always “{value}” on this server. {why}")))
    }
}

const NO_OTHER_STATISTICS: &str = "The panel makes its own statistics and does not use this program.";
const SECURE_ONLY: &str = "The ports without encryption only lead to those with it.";
const REGISTERED_ONLY: &str = "Only registered applications run, and each names who may use it.";

const FIXED: &[(&str, &str, &str)] = &[
    ("mailbox_storage_format", "maildir", "All mailboxes are kept in this format."),
    ("mailserver", "dovecot", "It is the only program for mailboxes that the panel works with."),
    ("roundcube_db", "sqlite", "Every mailbox has a database file of its own."),
    ("popbeforesmtp", "0", "Everybody signs in to send mail."),
    ("popbeforesmtpsenders", "0", "Everybody signs in to send mail."),
    ("domainowner_mail_pass", "0", "Only a mailbox's own password opens it."),
    ("eximmailtrap", "0", "The mail server's log names the account whose program sent a message. No header does."),
    ("skipboxcheck", "1", "Nobody gets a message when a single mailbox becomes full."),
    ("check_zone_syntax", "1", "A zone with an error would take the whole domain away."),
    ("check_zone_owner", "1", "Otherwise an account could take over a domain of another."),
    ("requiressl", "1", SECURE_ONLY),
    ("alwaysredirecttossl", "1", SECURE_ONLY),
    ("xframecpsrvd", "1", "Other sites cannot put the panel in a frame."),
    ("csp", "1", "The panel's own screens always have such a policy."),
    ("allow_deprecated_accesshash", "0", "Use API tokens."),
    ("emailpasswords", "0", "Passwords are not sent by mail."),
    ("usemysqloldpass", "0", "The database server does not know them any more."),
    ("password_hash_yescrypt", "0", "Not every system that an account can move to reads these."),
    ("database_prefix", "1", "Without it, names of different accounts could be the same."),
    ("permit_unregistered_apps_as_root", "0", REGISTERED_ONLY),
    ("permit_unregistered_apps_as_reseller", "0", REGISTERED_ONLY),
    ("permit_appconfig_entries_without_acls", "0", REGISTERED_ONLY),
    ("permit_appconfig_entries_without_features", "0", REGISTERED_ONLY),
    ("jaildefaultshell", "1", "An account gets a full shell only by a change of its own."),
    ("skipanalog", "1", NO_OTHER_STATISTICS),
    ("skipawstats", "1", NO_OTHER_STATISTICS),
    ("skipwebalizer", "1", NO_OTHER_STATISTICS),
    ("skipgoaccess", "1", NO_OTHER_STATISTICS),
    ("send_error_reports", "0", "The panel sends nothing to its makers."),
    ("display_cpanel_promotions", "0", "The panel shows no advertisements."),
    ("debugui", "0", "The panel has no such mode."),
];

const REFUSED: &[(&str, &[&str])] = &[
    (
        "The panel's programs and files have fixed places.",
        &["access_log", "stats_log", "root", "docroot", "engine", "enginepl", "engineroot", "VFILTERDIR"],
    ),
    ("It is documented as unused.", &["product", "version", "skipapacheclientsoptimizer", "tweak_unset_vars"]),
    (
        "The panel itself does not run on PHP. The limits for websites belong to each PHP version.",
        &[
            "php_max_execution_time",
            "php_memory_limit",
            "php_post_max_size",
            "php_upload_max_filesize",
            "phploader",
            "disable-php-as-reseller-security",
        ],
    ),
    ("Use “php_set_system_default_version”.", &["php_system_default_version"]),
    ("Use “setminimumpasswordstrengths”, which knows every kind of password.", &["minpwstrength"]),
    (
        "Rules for signing in are set under “Security”, not here.",
        &[
            "SecurityPolicy::PasswordAge",
            "SecurityPolicy::PasswordAge::maxage",
            "SecurityPolicy::PasswordStrength",
            "SecurityPolicy::SourceIPCheck",
            "SecurityPolicy::TwoFactorAuth",
            "SecurityPolicy::dnsclustering",
            "SecurityPolicy::xml-api",
            "skiphttpauth",
        ],
    ),
    (
        "Requests from other sites are refused by what the browser says about them, whatever the referrer is.",
        &["referrersafety", "referrerblanksafety"],
    ),
    (
        "It belongs to a program that this server does not use.",
        &[
            "awstatsbrowserupdate",
            "awstatsreversedns",
            "gzip_pigz_block_size",
            "gzip_pigz_processes",
            "securetmp_file_size",
            "maintenance_rpm_version_check",
            "maintenance_rpm_version_digest_check",
            "jailapache",
            "skipjailmanager",
            "enable_piped_logs",
            "skiptailwatchd",
            "skipmailauthoptimizer",
        ],
    ),
    ("Archives are always made with the same compression.", &["gzip_compression_level"]),
    (
        "Names such as webmail.example.com do not lead to the panel here.",
        &[
            "proxysubdomains",
            "proxysubdomainsoverride",
            "overwritecustomproxysubdomains",
            "autodiscover_proxy_subdomains",
            "autodiscover_host",
            "autodiscover_mail_service",
            "overwritecustomsrvrecords",
        ],
    ),
    (
        "The panel is one program for everybody, not one process for each visitor.",
        &["conserve_memory", "maxmem", "maxcpsrvdconnections", "dormant_services", "skipparentcheck"],
    ),
    ("The panel does not look up names of visitors' addresses.", &["dnslookuponconnect", "cpsrvd-domainlookup"]),
    (
        "Use the functions for services to choose and switch them.",
        &["skipchkservd", "ftpserver", "local_nameserver_type"],
    ),
    ("Exim's own log is the record, so there is nothing to switch off.", &["skipeximstats"]),
    (
        "The panel has one rule for the firewall. Use “smtpmailgidonly”.",
        &["skipfirewall", "skip_rules_added_by_configure_firewall_for_cpanel"],
    ),
    (
        "Websites run as the user of their account, so their mail never comes from a shared user.",
        &["nobodyspam", "query_apache_for_nobody_senders"],
    ),
    (
        "Servers that copy zones are set up one by one, with the functions for DNS.",
        &["cluster_autodisable_threshold", "cluster_failure_notifications", "dnsadminapp"],
    ),
    ("The limited shell has one fixed way of working.", &["jailmountbinsuid", "jailmountusrbinsuid", "jailprocmode"]),
    ("Every website runs as its account's user, which cannot read other accounts.", &["phpopenbasedirhome"]),
    ("Addresses of the form “/~user” do not exist here.", &["userdirprotect"]),
    ("Use the functions for database servers.", &["mysql-host", "mysql-version"]),
];

pub(super) fn fixed(module: Module, name: &str) -> Option<Fixed> {
    let found = FIXED.iter().find(|(n, ..)| module == Module::Main && *n == name);
    found.map(|&(name, value, why)| Fixed { name, value, why })
}

/// Why a documented setting cannot be set here.
pub(super) fn refused(module: Module, name: &str) -> Option<&'static str> {
    REFUSED.iter().find(|(_, names)| module == Module::Main && names.contains(&name)).map(|(why, _)| *why)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn every_name_is_there_once() {
        let mut seen = BTreeSet::new();
        let all = FIXED.iter().map(|(n, ..)| n).chain(REFUSED.iter().flat_map(|(_, names)| *names));
        all.for_each(|name| assert!(seen.insert(name), "{name} is there twice"));
    }
}
