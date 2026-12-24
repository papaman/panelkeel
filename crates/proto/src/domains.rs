//! Operations on the domains of an account: subdomains, addon domains, aliases and redirects.

use serde::{Deserialize, Serialize};

/// Labels that the server uses itself for every domain, or will use.
pub const RESERVED: &[&str] = &[
    "autoconfig",
    "autodiscover",
    "cpanel",
    "cpcalendars",
    "cpcontacts",
    "ftp",
    "mail",
    "webdisk",
    "webmail",
    "whm",
    "www",
];

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// The domains of one account, or of all that an administrator may see.
    List {
        account: Option<String>,
    },
    /// Without an account, the one that owns the parent domain.
    AddSubdomain {
        account: Option<String>,
        /// The complete name. `*.` at its beginning makes a wildcard.
        name: String,
        /// Must be a domain of the account that the name is below. Found if missing.
        parent: Option<String>,
        /// Relative to the home directory.
        docroot: Option<String>,
        canonical: bool,
    },
    /// Another name for the main website, or for the website of a subdomain.
    AddAlias {
        account: String,
        domain: String,
        on: Option<String>,
    },
    /// A domain with its own website: a subdomain, which is made if it is missing, and an alias on it.
    AddAddon {
        account: String,
        domain: String,
        subdomain: String,
        docroot: Option<String>,
    },
    /// Without an account, the one that owns the domain.
    Remove {
        account: Option<String>,
        domain: String,
        /// Refuses a domain of another kind.
        kind: Option<Kind>,
        /// The website that the alias must be on. For an addon domain it goes too, unless it has other aliases.
        subdomain: Option<String>,
    },
    /// Gives the main domain, an addon domain or an alias another name, with everything that belongs to it.
    Rename {
        account: String,
        domain: String,
        new: String,
    },
    SetDocroot {
        account: String,
        domain: String,
        docroot: String,
    },
    /// For administrators. The folder must exist.
    SetMainDocroot {
        account: String,
        docroot: String,
    },
    AddRedirect {
        account: String,
        redirect: Redirect,
    },
    RemoveRedirect {
        account: String,
        domain: String,
        path: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Main,
    Addon,
    Alias,
    Sub,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Www {
    Both,
    Without,
    Only,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Redirect {
    pub domain: String,
    pub www: Www,
    /// Begins with a slash.
    pub path: String,
    pub target: String,
    /// Everything below the path goes to the same place below the target.
    pub wildcard: bool,
    pub permanent: bool,
}

/// One website: the main domain or a subdomain, with the other domains that show it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Website {
    pub domain: String,
    /// The domain that a subdomain belongs to. Empty for the main domain.
    pub parent: String,
    /// Aliases on the main domain, or addon domains on a subdomain.
    pub aliases: Vec<String>,
    pub docroot: String,
    pub canonical: bool,
    pub https: bool,
    /// A certificate that browsers accept covers every name of the website.
    pub trusted: bool,
    /// The version of PHP it runs with, such as "8.3".
    pub php: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Account {
    pub user: String,
    pub owner: String,
    pub home: String,
    pub ip: String,
    pub ipv6: Option<std::net::Ipv6Addr>,
    pub contact_email: String,
    /// The main website comes first.
    pub websites: Vec<Website>,
    pub redirects: Vec<Redirect>,
}

impl Account {
    /// Every domain, in the order main, addon, alias, sub.
    pub fn domains(&self) -> Vec<(Kind, &str, &Website)> {
        let mut all = Vec::new();
        for (n, w) in self.websites.iter().enumerate() {
            let (own, other) = if n == 0 { (Kind::Main, Kind::Alias) } else { (Kind::Sub, Kind::Addon) };
            all.push((own, w.domain.as_str(), w));
            all.extend(w.aliases.iter().map(|a| (other, a.as_str(), w)));
        }
        all.sort_by_key(|(kind, name, _)| (*kind, *name));
        all
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Changed {
    pub user: String,
    pub domain: String,
    pub kind: Kind,
    /// Complete path of the document root.
    pub docroot: String,
    /// What the caller should know, such as parts that do not work on this server.
    pub notes: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Accounts(Vec<Account>),
    Changed(Box<Changed>),
}
