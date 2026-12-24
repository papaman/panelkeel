//! Sign-in with an identity that another provider confirms (OpenID Connect).

use crate::Secret;
use crate::session::Service;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Documented. The provider's ID follows.
pub const START: &str = "openid_connect";
pub const RETURN: &str = "openid_connect_callback";
/// Documented name of the only protocol.
pub const PROTOCOL: &str = "openid_connect";
pub const SERVICES: [Service; 3] = [Service::Customer, Service::Admin, Service::Mail];

/// The documented name of a service in this part.
pub fn service_name(service: Service) -> &'static str {
    match service {
        Service::Customer => "cpaneld",
        Service::Admin => "whostmgrd",
        Service::Mail => "webmaild",
    }
}

pub fn service(name: &str) -> Option<Service> {
    SERVICES.into_iter().find(|s| service_name(*s) == name)
}

/// The port that browsers use.
pub fn port(service: Service) -> u16 {
    match service {
        Service::Customer => 2083,
        Service::Admin => 2087,
        Service::Mail => 2096,
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Op {
    /// What the sign-in page offers. For everyone, like the next three.
    Buttons {
        service: Service,
    },
    /// Somebody chose a provider.
    Begin {
        provider: String,
        service: Service,
        /// The host name in the browser's address. The provider sends people back only to the server's own.
        host: String,
        /// To link another identity, even if this one has a login already.
        connect: bool,
    },
    /// The provider sent somebody back. `attempt` is the secret that `Begin` gave to the same browser.
    Finish {
        provider: String,
        service: Service,
        attempt: Secret,
        state: Secret,
        code: Secret,
        /// The provider's name for itself, if the address has it.
        issuer: Option<String>,
    },
    /// Links the identity of a finished attempt to the login whose session this is.
    Connect {
        attempt: Secret,
    },
    /// The links of an account's user. A team user sees their own instead.
    Own {
        user: String,
    },
    RemoveOwn {
        user: String,
        provider: String,
        subject: String,
    },
    /// All that follow are for administrators.
    Providers,
    Add {
        id: String,
        name: String,
        /// The address below which `.well-known/openid-configuration` is.
        issuer: String,
    },
    Remove {
        id: String,
    },
    SetClient {
        provider: String,
        service: Service,
        client: Client,
    },
    /// Only what is given changes.
    SetDisplay {
        provider: String,
        service: Service,
        display: Change,
    },
    Enable {
        provider: String,
        service: Service,
        on: bool,
    },
    /// Turns off the providers that cannot work.
    Check,
    /// Those of the accounts that the caller manages.
    Links,
    Link {
        login: String,
        provider: String,
        subject: String,
        name: String,
    },
    Unlink {
        login: String,
        provider: String,
        subject: String,
    },
}

/// What the provider knows this server as.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    pub id: String,
    pub secret: Secret,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Change {
    pub color: Option<String>,
    pub text_color: Option<String>,
    pub name: Option<String>,
    pub label: Option<String>,
    /// In base64, and its type.
    pub icon: Option<String>,
    pub icon_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Button {
    pub provider: String,
    pub name: String,
    /// The whole text of the button.
    pub label: String,
    /// Six hexadecimal digits.
    pub color: String,
    pub text_color: String,
    /// In base64. Empty without a picture.
    pub icon: String,
    pub icon_type: String,
    /// Where the button leads.
    pub link: String,
    pub documentation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Door {
    pub service: Service,
    pub enabled: bool,
    pub client: Option<Client>,
    pub button: Button,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Provider {
    pub id: String,
    pub name: String,
    pub issuer: String,
    /// Comes with the panel, and cannot be removed.
    pub built_in: bool,
    /// One for each service.
    pub doors: Vec<Door>,
    /// What to give the provider as addresses to return to.
    pub returns: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Link {
    pub login: String,
    pub provider: String,
    pub subject: String,
    /// How the provider calls the person, for people to read.
    pub name: String,
    pub at: i64,
}

/// What became of a provider that is on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Checked {
    pub id: String,
    pub name: String,
    pub problem: String,
    pub disabled: Vec<Service>,
    /// Service, and why it stays on.
    pub left_on: Vec<(Service, String)>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Done,
    Buttons(Vec<Button>),
    /// The browser keeps the secret, and goes to the address of the provider.
    Begun {
        attempt: Secret,
        address: String,
    },
    /// Begin again there, where the provider sends people back to.
    Elsewhere(String),
    Finished {
        /// Who can sign in with this identity.
        logins: Vec<String>,
        connect: bool,
        provider: String,
        name: String,
    },
    Connected(String),
    Providers(Vec<Provider>),
    Links(Vec<Link>),
    Checked(Vec<Checked>),
}

/// The second half of a sign-in with a provider, in `Auth`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proven {
    pub attempt: Secret,
    pub login: String,
    pub service: Service,
    pub ip: IpAddr,
}
