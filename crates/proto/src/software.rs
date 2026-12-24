//! Operations on the programs of the server: PHP versions and extensions, the
//! distribution's packages, and the panel itself.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// Installed versions of PHP and those that can be installed, with their extensions.
    Php,
    Packages {
        state: Filter,
    },
    Describe {
        packages: Vec<String>,
    },
    /// What a change would do. Changes nothing.
    Plan(Change),
    /// Begins work that goes on by itself, and answers with its number.
    Start(Work),
    Job {
        id: u32,
    },
    /// The last ones, newest first.
    Jobs,
    /// Whole lines from this byte on.
    Log {
        id: u32,
        offset: u64,
    },
    /// Versions by package, of what the server and the panel use.
    Versions,
    /// Packages that the panel needs and that are not there.
    Missing,
    Panel,
    /// Without a value, one stays as it is.
    SetPreferences {
        panel: Option<Frequency>,
        system: Option<Frequency>,
        tier: Option<Tier>,
    },
    Profiles,
    SaveProfile {
        file: String,
        profile: Profile,
        overwrite: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Filter {
    Any,
    Installed,
    NotInstalled,
    Updatable,
}

/// Names of the distribution's packages.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Change {
    pub install: Vec<String>,
    pub remove: Vec<String>,
    pub upgrade: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Work {
    Change(Change),
    Upgrade {
        /// Only packages that the panel's services need.
        only_ours: bool,
        kernel: bool,
    },
    /// Reads the lists of packages again.
    Refresh,
    /// The same with new files, and finishes what an interruption left.
    Repair,
    /// Asks whether there is a new version of the panel.
    Look {
        tier: Tier,
    },
    UpdatePanel {
        tier: Tier,
    },
    /// Puts the files and settings of the installed version of the panel back.
    RepairPanel,
}

impl Work {
    pub fn is_about_the_panel(&self) -> bool {
        matches!(self, Self::UpdatePanel { .. } | Self::RepairPanel)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Frequency {
    Daily,
    /// Only when somebody asks for it.
    #[default]
    Manual,
    /// Not even then.
    Never,
}

/// How well tried a version of the panel is.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier {
    Edge,
    Current,
    #[default]
    Release,
    Stable,
    Lts,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Php {
    /// Such as "8.3".
    pub version: String,
    pub installed: bool,
    pub default: bool,
    /// The distribution's own. The panel's programs need it.
    pub fixed: bool,
    pub websites: usize,
    /// Whether another source of packages must be added first.
    pub new_source: bool,
    /// Without the ones that every version has. Empty before its source is there.
    pub extensions: Vec<Extension>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Extension {
    pub name: String,
    pub package: String,
    pub about: String,
    pub installed: bool,
    /// The panel's programs need it.
    pub fixed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Installed,
    NotInstalled,
    Updatable,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Package {
    pub name: String,
    pub state: State,
    pub installed: Option<String>,
    pub latest: Option<String>,
    pub architecture: String,
    pub section: String,
    pub about: String,
    pub description: String,
    pub homepage: String,
    /// Of the installed files, in bytes.
    pub size: u64,
    pub source: String,
    pub requires: Vec<String>,
    pub conflicts: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub install: Vec<String>,
    pub remove: Vec<String>,
    pub upgrade: Vec<String>,
    pub unaffected: Vec<String>,
    /// For the administrator.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Job {
    pub id: u32,
    pub work: Work,
    pub started: i64,
    pub ended: Option<i64>,
    /// Nothing while it runs.
    pub ok: Option<bool>,
    /// Why it failed, or what else to know.
    pub message: String,
}

impl Job {
    pub fn is_active(&self) -> bool {
        self.ok.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Panel {
    pub version: String,
    pub tier: Tier,
    pub panel: Frequency,
    pub system: Frequency,
    /// Whether this build knows where new versions are, and whose signature they must have.
    pub can_update: bool,
    /// What the last look found, and when that was.
    pub newest: Option<String>,
    pub looked: Option<i64>,
}

/// A list of packages with a name, to install them together.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub name: String,
    pub desc: String,
    pub version: String,
    pub pkgs: Vec<String>,
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Php(Vec<Php>),
    Packages(Vec<String>),
    Details(Vec<Package>),
    Plan(Plan),
    /// `new` is false if the same work was running already.
    Started {
        id: u32,
        new: bool,
        log: String,
    },
    Job(Job),
    Jobs(Vec<Job>),
    Log {
        lines: Vec<String>,
        offset: u64,
        active: bool,
    },
    Versions(BTreeMap<String, String>),
    Panel(Panel),
    /// By the names of their files.
    Profiles {
        folder: String,
        all: BTreeMap<String, Profile>,
    },
    Saved {
        path: String,
        already: bool,
    },
}
