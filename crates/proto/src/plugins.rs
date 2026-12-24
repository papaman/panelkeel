//! Operations on plugins: menu entries, registered applications and their pages.

use crate::session::Service;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use std::collections::BTreeMap;

/// A plugin's page leaves these in the texts of the frame, for its title.
pub const TITLE: &str = "%PANELKEEL-TITLE%";

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// The entries for the menu of whoever is signed in. Sessions only, like the next two.
    Menu,
    Icon {
        id: String,
    },
    Page(Box<Page>),
    /// The groups and links that plugins added. For root, like all that follow.
    Items,
    Install {
        theme: String,
        items: Vec<Item>,
    },
    /// By the IDs that the plugin's own list has.
    Uninstall {
        theme: String,
        groups: Vec<String>,
        links: Vec<String>,
    },
    Applications,
    /// Registers an application from the text of its configuration file.
    Register {
        /// Without a folder and without `.conf`.
        file: String,
        text: String,
    },
    Unregister {
        name: String,
    },
}

/// A request for a page of a plugin.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    /// After the security token, as the browser sent it.
    pub path: String,
    pub query: String,
    pub post: bool,
    /// Names in lower case. Without the panel's own cookies.
    pub headers: BTreeMap<String, String>,
    pub body: Blob,
    /// The panel's frame before and after the content, for plugins that ask for it.
    pub header: String,
    pub footer: String,
}

impl std::fmt::Debug for Page {
    /// The rest can hold what somebody typed.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {:?}", if self.post { "POST" } else { "GET" }, self.path)
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Item {
    Group(Group),
    Link(Link),
}

/// A group in the menu of customers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub id: String,
    pub name: String,
    pub order: i64,
}

/// An entry in the menu of customers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Link {
    pub id: String,
    pub name: String,
    pub order: i64,
    pub group: String,
    /// A web address, or a path in the folder of the theme.
    pub uri: String,
    pub target: Option<String>,
    pub description: String,
    pub feature: String,
    /// Whether the feature belongs in feature lists.
    pub listed: bool,
    pub icon: Option<Icon>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Icon {
    /// `image/svg+xml` or `image/png`.
    pub kind: String,
    pub content: Blob,
}

/// A link that is there, and the theme that it is for.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Installed {
    pub theme: String,
    pub item: Item,
}

/// A program that has pages, from its file in `/var/cpanel/apps`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Application {
    pub name: String,
    pub file: String,
    /// `cpanel`, `whostmgr` or `webmail`.
    pub services: Vec<String>,
    pub urls: Vec<String>,
    pub user: Option<String>,
    /// A folder with a `php.ini`, below `/usr/local/cpanel/3rdparty`.
    pub php_config: Option<String>,
    pub acls: Vec<String>,
    pub features: Vec<String>,
    pub entry_url: Option<String>,
    pub display_name: Option<String>,
    pub icon: Option<String>,
    pub target: Option<String>,
    pub search_text: Option<String>,
}

/// What the menu shows of a plugin.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub group: String,
    /// Set if a plugin brought the group.
    pub group_name: Option<String>,
    pub name: String,
    pub about: String,
    pub words: String,
    /// A web address, or a path after the security token.
    pub address: String,
    /// A path after the security token.
    pub icon: Option<String>,
    pub target: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Menu(Vec<Entry>),
    Icon(Icon),
    Page(Answer),
    Items(Vec<Installed>),
    /// What had no effect.
    Changed(Vec<String>),
    Applications(Vec<Application>),
}

/// Checked: a status and headers that a plugin may set.
#[derive(Debug, Serialize, Deserialize)]
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Blob,
}

/// Bytes, as text in messages.
#[derive(Clone, Default, PartialEq)]
pub struct Blob(pub Vec<u8>);

impl std::fmt::Debug for Blob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{} bytes]", self.0.len())
    }
}

impl Serialize for Blob {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        to.serialize_str(&STANDARD.encode(&self.0))
    }
}

impl<'a> Deserialize<'a> for Blob {
    fn deserialize<D: Deserializer<'a>>(from: D) -> Result<Self, D::Error> {
        STANDARD.decode(String::deserialize(from)?).map(Self).map_err(D::Error::custom)
    }
}

/// How the configuration files name a service.
pub fn service_name(service: Service) -> &'static str {
    match service {
        Service::Customer => "cpanel",
        Service::Admin => "whostmgr",
        Service::Mail => "webmail",
    }
}
