//! How websites behave: the version and the settings of PHP, and hotlinks.

use crate::Secret;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Where a set of PHP settings applies. The first is for administrators.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// Every website that uses this version.
    Version(String),
    /// Every website of the account.
    Account(String),
    /// One website of the account.
    Website { account: String, site: String },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// The installed versions, and the default. Every account may know them.
    Versions,
    /// `None` chooses the newest.
    SetDefault {
        version: Option<String>,
    },
    /// Of one account, or of all that the caller may see.
    Websites {
        account: Option<String>,
    },
    /// Without `version` the websites keep theirs.
    Choose {
        account: Option<String>,
        sites: Vec<String>,
        version: Option<Choice<String>>,
        pool: Option<Pool>,
    },
    ReadSettings {
        scope: Scope,
    },
    /// Replaces the text of the settings. PHP has settings for passwords, so no log may show it.
    WriteSettings {
        scope: Scope,
        text: Secret,
    },
    /// Changes the named settings and keeps the others.
    ChangeSettings {
        scope: Scope,
        values: Vec<(String, String)>,
    },
    /// Of one website, or what applies to all without their own.
    ReadPool {
        site: Option<String>,
    },
    WritePool {
        site: Option<String>,
        changes: Pool,
        only_check: bool,
    },
    Hotlinks {
        account: String,
    },
    /// `None` ends the protection.
    SetHotlinks {
        account: String,
        hotlinks: Option<Hotlinks>,
    },
    /// Endings of file names, without the dot, that PHP runs besides its own.
    PhpEndings {
        account: String,
    },
    SetPhpEnding {
        account: String,
        ending: String,
        on: bool,
    },
    /// Megabytes of memory that programs can still get.
    Memory,
}

/// Always run by PHP.
pub const PHP_ENDINGS: &[&str] = &["php", "phtml"];

/// An own value, or the server's. An `Option` in another one would not survive JSON.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Choice<T> {
    Server,
    Own(T),
}

impl<T> Choice<T> {
    pub fn from(value: Option<T>) -> Self {
        value.map_or(Self::Server, Self::Own)
    }

    pub fn own(self) -> Option<T> {
        match self {
            Self::Server => None,
            Self::Own(value) => Some(value),
        }
    }
}

/// Limits of PHP-FPM, and settings that go with them. What is not set comes from the server's values.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Pool {
    pub max_children: Option<u32>,
    pub max_requests: Option<u32>,
    /// Seconds.
    pub idle_timeout: Option<u32>,
    pub settings: BTreeMap<String, PoolSetting>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PoolSetting {
    pub value: String,
    /// The website cannot change it.
    pub fixed: bool,
}

impl Pool {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// This one's values, and the other's where it has none.
    pub fn over(&self, other: &Self) -> Self {
        let mut settings = other.settings.clone();
        settings.extend(self.settings.clone());
        Self {
            max_children: self.max_children.or(other.max_children),
            max_requests: self.max_requests.or(other.max_requests),
            idle_timeout: self.idle_timeout.or(other.idle_timeout),
            settings,
        }
    }
}

/// Files that other websites may not show.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hotlinks {
    /// Addresses of websites that may.
    pub allowed: Vec<String>,
    /// Endings of file names, without the dot.
    pub endings: Vec<String>,
    /// Where others are sent instead.
    pub target: String,
    /// Whether a visit without a referring address is welcome.
    pub allow_direct: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Website {
    pub account: String,
    pub owner: String,
    pub domain: String,
    pub docroot: String,
    pub home: String,
    pub main: bool,
    pub suspended: bool,
    /// The version it runs with, such as "8.3".
    pub version: String,
    /// It has no choice of its own.
    pub follows_default: bool,
    /// Complete, with the server's values.
    pub pool: Pool,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    /// Oldest first.
    Versions {
        installed: Vec<String>,
        default: Option<String>,
    },
    Websites(Vec<Website>),
    /// `values` are those in effect at this place, by name.
    Settings {
        text: String,
        values: BTreeMap<String, String>,
    },
    Pool(Pool),
    Hotlinks(Option<Hotlinks>),
    PhpEndings(Vec<String>),
    Memory(u64),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Kind {
    Switch,
    Number,
    /// A number that can end in K, M or G.
    Size,
    TimeZone,
    Path,
    /// Names of error levels with `&`, `|`, `~` and `^`.
    Levels,
    Functions,
}

/// Who can set a PHP setting where, in PHP's own terms.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mode {
    /// Only for the whole server or a pool.
    System,
    /// Also for a folder.
    Folder,
    /// Also in a script.
    Anywhere,
}

pub struct Setting {
    pub name: &'static str,
    pub kind: Kind,
    pub mode: Mode,
    /// PHP's own, without any file.
    pub default: &'static str,
    pub about: &'static str,
}

const fn setting(name: &'static str, kind: Kind, mode: Mode, default: &'static str, about: &'static str) -> Setting {
    Setting { name, kind, mode, default, about }
}

/// Everything that the panel changes by name. Whatever separates accounts, such
/// as `open_basedir`, is not here, so nobody can change it through the panel.
pub const SETTINGS: &[Setting] = &[
    setting("allow_url_fopen", Kind::Switch, Mode::System, "1", "Scripts can open web addresses like files."),
    setting(
        "allow_url_include",
        Kind::Switch,
        Mode::System,
        "0",
        "Scripts can run code from a web address. Dangerous.",
    ),
    setting("date.timezone", Kind::TimeZone, Mode::Anywhere, "UTC", "The time zone of scripts."),
    setting("disable_functions", Kind::Functions, Mode::System, "", "Functions that scripts cannot use."),
    setting("display_errors", Kind::Switch, Mode::Anywhere, "1", "Visitors see the error messages of scripts."),
    setting("enable_dl", Kind::Switch, Mode::System, "1", "Scripts can load extensions of PHP."),
    setting("error_reporting", Kind::Levels, Mode::Anywhere, "E_ALL", "The kinds of errors that PHP reports."),
    setting("file_uploads", Kind::Switch, Mode::System, "1", "Visitors can send files to scripts."),
    setting(
        "include_path",
        Kind::Path,
        Mode::Anywhere,
        ".:/usr/share/php",
        "Folders where scripts look for other scripts.",
    ),
    setting("log_errors", Kind::Switch, Mode::Anywhere, "1", "PHP writes errors to the error log."),
    setting("max_execution_time", Kind::Number, Mode::Anywhere, "30", "Seconds that a script may work."),
    setting(
        "max_input_time",
        Kind::Number,
        Mode::Folder,
        "-1",
        "Seconds that a script may take to read what a visitor sends.",
    ),
    setting("max_input_vars", Kind::Number, Mode::Folder, "1000", "Fields that a form may have."),
    setting("memory_limit", Kind::Size, Mode::Anywhere, "128M", "Memory that a script may use."),
    setting("post_max_size", Kind::Size, Mode::Folder, "8M", "The most that a visitor may send at once."),
    setting(
        "session.gc_maxlifetime",
        Kind::Number,
        Mode::Anywhere,
        "1440",
        "Seconds after which an unused session may be deleted.",
    ),
    setting("short_open_tag", Kind::Switch, Mode::Folder, "1", "Scripts may begin with “<?” instead of “<?php”."),
    setting("upload_max_filesize", Kind::Size, Mode::Folder, "2M", "The largest file that a visitor may send."),
    setting("zlib.output_compression", Kind::Switch, Mode::Anywhere, "0", "PHP compresses its pages."),
];

pub fn find(name: &str) -> Option<&'static Setting> {
    SETTINGS.iter().find(|s| s.name == name)
}
