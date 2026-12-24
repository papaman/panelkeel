//! Traffic, visits and logs of websites.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Traffic of one account.
    Traffic {
        account: String,
    },
    /// Traffic of every account that the caller may see, in one month.
    TrafficOfAll {
        year: i32,
        month: u32,
    },
    Limit {
        user: String,
        megabytes: crate::Limit,
    },
    Visits {
        account: String,
        domain: String,
    },
    /// Whether visits of each website are counted.
    Counting {
        account: String,
    },
    SetCounting {
        account: String,
        domain: String,
        on: bool,
    },
    /// The newest visits, from the web server's log.
    Visitors {
        account: String,
        domain: String,
        most: usize,
    },
    /// The newest lines about the account in the web server's error log.
    WebErrors {
        account: String,
        domain: String,
        most: usize,
    },
    /// The files with PHP's errors.
    ErrorFiles {
        account: String,
        domain: String,
    },
    ErrorFile {
        account: String,
        domain: String,
        which: ErrorFile,
        most: usize,
    },
    ArchiveSettings {
        account: String,
    },
    SetArchive {
        account: String,
        archive: Option<bool>,
        only_this_month: Option<bool>,
        days: Option<crate::web::Choice<u32>>,
    },
    Archives {
        account: String,
    },
    DeleteArchive {
        account: String,
        file: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorFile {
    /// Where the panel sends the errors of websites.
    Panel,
    /// `error_log` in the document root, where scripts from elsewhere often write.
    Docroot,
    Home,
}

/// Bytes sent to visitors.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Traffic {
    /// By website, then the Unix time at which the hour began.
    pub hours: BTreeMap<String, BTreeMap<i64, u64>>,
    /// By website, then the day in the server's time zone, as year-month-day.
    pub days: BTreeMap<String, BTreeMap<String, u64>>,
}

impl Traffic {
    /// `month` is year-month. Per website.
    pub fn month<'a>(&'a self, month: &'a str) -> impl Iterator<Item = (&'a str, u64)> {
        let of = move |days: &BTreeMap<String, u64>| {
            days.iter().filter(|(d, _)| d.strip_prefix(month).is_some_and(|r| r.starts_with('-'))).map(|(_, b)| b).sum()
        };
        self.days.iter().map(move |(site, days)| (site.as_str(), of(days)))
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Day {
    pub hits: u64,
    /// Without pictures, styles, scripts and the like, and without robots.
    pub pages: u64,
    pub visits: u64,
    pub bytes: u64,
}

/// Counts of one month.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Month {
    /// Without what follows a question mark.
    pub paths: BTreeMap<String, u64>,
    /// Hosts only.
    pub referrers: BTreeMap<String, u64>,
    pub codes: BTreeMap<u16, u64>,
    pub robots: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Visits {
    /// By year-month-day.
    pub days: BTreeMap<String, Day>,
    /// By year-month.
    pub months: BTreeMap<String, Month>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Visitor {
    pub ip: String,
    pub at: i64,
    pub method: String,
    pub path: String,
    pub version: String,
    pub code: u16,
    pub bytes: u64,
    pub referrer: String,
    pub agent: String,
    pub secure: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountTraffic {
    pub user: String,
    pub domain: String,
    pub owner: String,
    pub ip: String,
    pub package: String,
    pub limit_mb: crate::Limit,
    /// Name, bytes, and whether it is gone.
    pub websites: Vec<(String, u64, bool)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogFile {
    pub which: ErrorFile,
    pub path: String,
    /// Size and the time of the last change, or why there is none.
    pub found: Result<(u64, i64), String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Archive {
    pub on: bool,
    pub only_this_month: bool,
    /// Nothing for the server's value, 0 for ever.
    pub days: Option<u32>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Traffic {
        traffic: Traffic,
        today: String,
        limit_mb: crate::Limit,
    },
    TrafficOfAll(Vec<AccountTraffic>),
    Visits {
        site: String,
        visits: Visits,
        today: String,
    },
    /// Name of the website, and whether its visits are counted.
    Counting(Vec<(String, bool)>),
    Visitors(Vec<Visitor>),
    Lines(Vec<String>),
    Files(Vec<LogFile>),
    File {
        file: LogFile,
        lines: Vec<String>,
        partial: bool,
    },
    /// With the days that count for accounts without a choice of their own.
    Archive {
        choice: Archive,
        server_days: u32,
    },
    /// Name, complete path, time of the last change.
    Archives(Vec<(String, String, i64)>),
}
