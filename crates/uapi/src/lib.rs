//! UAPI functions: the interface that customers and their tools use.
//!
//! Every function works on one account. Error texts are our own.

#![recursion_limit = "256"]

mod account;
pub mod api2;
pub mod apps;
pub mod backup;
pub mod calendars;
mod charset;
mod cron;
pub mod delivery;
pub mod dns;
pub mod dnssec;
pub mod domains;
pub mod dynamic;
mod external;
mod facts;
pub mod features;
pub mod fileman;
pub mod folders;
pub mod ftp;
mod hooks;
mod keys;
pub mod lists;
pub mod lookup;
pub mod mail;
pub mod mailbox;
pub mod mysql;
pub mod people;
mod personal;
pub mod php;
pub mod postgresql;
pub mod protection;
pub mod quota;
pub mod records;
pub mod security;
pub mod server;
mod session;
pub mod sites;
pub mod ssh;
pub mod ssl;
pub mod stats;
mod tokens;
mod tools;
mod transfer;
pub mod viruses;
pub mod waiting;
mod web;
pub mod webapp;
pub mod webdisk;

use panelkeel_api::{Params, uapi::apply_output_controls};
use panelkeel_proto::*;
use serde_json::{Map, Value, json};
use std::cell::RefCell;

pub enum Response {
    Answer(Value),
    /// Bad credentials. The transport decides how to report it.
    AccessDenied,
}

pub enum Stop {
    Denied,
    Message(String),
    /// Not a failure: for functions that answer with the status itself, and a message about it.
    Answer(Value, Option<String>),
}

impl From<String> for Stop {
    fn from(m: String) -> Self {
        Self::Message(m)
    }
}

impl From<&str> for Stop {
    fn from(m: &str) -> Self {
        Self::Message(m.into())
    }
}

/// `Ok` holds the `data` value, null where the function has none.
pub type Handled = Result<Value, Stop>;
pub type Handler = fn(&Ctx) -> Handled;

pub struct Ctx<'a> {
    /// The account that the call is for. The broker checks that the caller may use it.
    pub user: &'a str,
    pub params: &'a Params,
    auth: &'a dyn Fn() -> Auth,
    broker: &'a dyn Broker,
    /// What the caller should know about a success.
    notes: RefCell<Vec<String>>,
    warnings: RefCell<Vec<String>>,
    /// Published values beside the data.
    metadata: RefCell<Map<String, Value>>,
}

impl Ctx<'_> {
    /// Tells the caller about something that was not done as asked.
    fn warn(&self, message: impl Into<String>) {
        self.warnings.borrow_mut().push(message.into());
    }

    /// The mailbox that is signed in to webmail, for functions that would otherwise act on the whole account.
    /// Only a claim: the broker checks who it is, and what such a caller may do.
    pub fn mailbox(&self) -> Option<String> {
        match (self.auth)() {
            Auth::Session { id, service: panelkeel_proto::session::Service::Mail, .. } => {
                Some(panelkeel_proto::session::user_of(&id).into())
            }
            _ => None,
        }
    }

    pub fn call(&self, op: Op) -> Result<Reply, Stop> {
        match self.broker.call(Request { auth: (self.auth)(), op }) {
            Ok(Ok(reply)) => Ok(reply),
            Ok(Err(Failure::AccessDenied)) => Err(Stop::Denied),
            Ok(Err(Failure::MissingPrivilege(acl))) => {
                Err(Stop::Message(format!("You do not have the “{acl}” privilege that this function needs.")))
            }
            Ok(Err(Failure::Rejected(m))) => Err(Stop::Message(m)),
            Err(e) => {
                panelkeel_log::error!("broker unavailable: {e}");
                Err(Stop::Message("The server's account service is not available.".into()))
            }
        }
    }
}

fn unexpected() -> Stop {
    Stop::Message("The server's account service sent an unexpected answer.".into())
}

type Module = (&'static str, &'static [(&'static str, Handler)]);

const MODULES: &[Module] = &[
    ("AccountEnhancements", account::ENHANCEMENTS),
    ("ActiveSessions", account::ACTIVE_SESSIONS),
    ("AddonDomain", domains::ADDON_DOMAIN),
    ("Backup", backup::BACKUP),
    ("BackupInfo", backup::BACKUP_INFO),
    ("Batch", facts::BATCH),
    ("Bandwidth", stats::BANDWIDTH),
    ("BlockIP", security::BLOCK_IP),
    ("CCS", calendars::CCS),
    ("CPDAVD", calendars::CPDAVD),
    ("DAV", calendars::DAV),
    ("Branding", facts::BRANDING),
    ("CacheBuster", personal::CACHE_BUSTER),
    ("Chrome", facts::CHROME),
    ("Chkservd", facts::CHKSERVD),
    ("ContactInformation", personal::CONTACT_INFORMATION),
    ("Contactus", personal::CONTACT_US),
    ("DenyIp", security::DENY_IP),
    ("BoxTrapper", waiting::WAITING),
    ("CSVImport", facts::CSV_IMPORT),
    ("DNS", dns::FUNCTIONS),
    ("DCV", ssl::DCV),
    ("DirectoryIndexes", folders::INDEXES),
    ("DirectoryPrivacy", folders::PRIVACY),
    ("DNSSEC", dnssec::FUNCTIONS),
    ("DirectoryProtection", tools::DIRECTORY_PROTECTION),
    ("DiskUsage", tools::DISK_USAGE),
    ("Domain", facts::DOMAIN),
    ("DomainInfo", domains::DOMAIN_INFO),
    ("DomainLookup", domains::DOMAIN_LOOKUP),
    ("DynamicDNS", dynamic::FUNCTIONS),
    ("EA4", facts::EA4),
    ("Email", mail::EMAIL),
    ("EmailAuth", mail::EMAIL_AUTH),
    ("Encoding", tools::ENCODING),
    ("ExtractInfo", tools::EXTRACT_INFO),
    ("FSTest", tools::FS_TEST),
    ("Features", features::FEATURES),
    ("ExternalAuthentication", external::FUNCTIONS),
    ("Fileman", fileman::FUNCTIONS),
    ("Ftp", ftp::FUNCTIONS),
    ("GPG", keys::GPG),
    ("ImageManager", tools::IMAGE_MANAGER),
    ("Integration", external::INTEGRATION),
    ("KnownHosts", keys::KNOWN_HOSTS),
    ("LangPHP", php::FUNCTIONS),
    ("LastLogin", personal::LAST_LOGIN),
    ("Locale", personal::LOCALE),
    ("LogManager", stats::LOG_MANAGER),
    ("Mailboxes", mail::MAILBOXES),
    ("Mime", domains::MIME),
    ("ModSecurity", security::MOD_SECURITY),
    ("Mysql", mysql::FUNCTIONS),
    ("News", personal::NEWS),
    ("Notifications", personal::NOTIFICATIONS),
    ("PanelKeelApps", apps::APPS),
    ("PanelKeelFiles", tools::PANEL_KEEL_FILES),
    ("PanelKeelLists", lists::LISTS),
    ("PanelKeelMail", delivery::OWN),
    ("PanelKeelViruses", viruses::MORE),
    ("PanelKeelTeam", people::OWN),
    ("PanelKeelWebmail", mailbox::OWN),
    ("PanelKeelWordPress", apps::WORDPRESS),
    ("Postgresql", postgresql::FUNCTIONS),
    // Ours. The documentation has no function in this form for what the screens show.
    ("PanelKeel", stats::PANEL_KEEL),
    ("PanelKeel", transfer::FUNCTIONS),
    ("PanelKeel", &[("trace_route", lookup::route)]),
    ("Park", domains::PARK),
    ("PanelKeelCertificates", ssl::OWN),
    ("Parser", facts::PARSER),
    ("PassengerApps", apps::PASSENGER_APPS),
    ("Passwd", tools::PASSWD),
    ("Passwd", webdisk::PASSWD),
    ("PasswdStrength", security::PASSWD_STRENGTH),
    ("Personalization", personal::PERSONALIZATION),
    ("Pushbullet", personal::PUSH),
    ("Quota", quota::FUNCTIONS),
    ("Resellers", features::RESELLERS),
    ("ResourceUsage", account::RESOURCE_USAGE),
    ("Restore", backup::RESTORE),
    ("SSH", ssh::FUNCTIONS),
    ("SSL", ssl::FUNCTIONS),
    ("ServerInformation", server::FUNCTIONS),
    ("Session", session::SESSION),
    ("SpamAssassin", mail::SPAM_ASSASSIN),
    ("Stats", stats::STATS),
    ("StatsBar", facts::STATS_BAR),
    ("StatsManager", facts::STATS_MANAGER),
    ("SubDomain", domains::SUB_DOMAIN),
    ("Team", people::TEAM),
    ("TeamRoles", people::TEAM_ROLES),
    ("Themes", personal::THEMES),
    ("Tokens", tokens::FUNCTIONS),
    ("Trash", tools::TRASH),
    ("TwoFactorAuth", security::TWO_FACTOR_AUTH),
    ("cPGreyList", protection::GREYLIST),
    ("ClamScanner", viruses::SCANNER),
    ("UserManager", people::USER_MANAGER),
    ("UserData", personal::USER_DATA),
    ("UserTasks", apps::USER_TASKS),
    ("Users", account::USERS),
    ("Variables", account::VARIABLES),
    ("VersionControl", apps::VERSION_CONTROL),
    ("VersionControlDeployment", apps::DEPLOYMENT),
    ("WebApp", webapp::FUNCTIONS),
    ("WebDisk", webdisk::FUNCTIONS),
    ("WebVhosts", facts::WEB_VHOSTS),
    ("WebmailApps", session::WEBMAIL_APPS),
    ("WebsiteBackup", sites::WEBSITE_BACKUP),
    ("WordPressBackup", sites::WORDPRESS_BACKUP),
    ("WordPressRestore", sites::WORDPRESS_RESTORE),
    ("WordPressSite", sites::WORDPRESS_SITE),
    ("ZoneEdit", dns::ZONE_EDIT),
];

const OUTPUT_CONTROLS: &[&str] = &[
    "api.filter",
    "api.filter_column",
    "api.filter_term",
    "api.filter_type",
    "api.paginate",
    "api.paginate_page",
    "api.paginate_size",
    "api.paginate_start",
    "api.sort",
    "api.sort_column",
    "api.sort_method",
    "api.sort_reverse",
];

/// The functions this server has, as `Module/function`.
pub fn functions() -> impl Iterator<Item = String> {
    MODULES.iter().flat_map(|(m, f)| f.iter().map(move |(n, _)| format!("{m}/{n}")))
}

/// Runs one function. The answer is the bare result; `uapi` and API 1 wrap it.
pub fn dispatch(
    module: &str,
    function: &str,
    user: &str,
    params: &Params,
    auth: &dyn Fn() -> Auth,
    broker: &dyn Broker,
) -> Response {
    let ctx = Ctx {
        user,
        params,
        auth,
        broker,
        notes: RefCell::default(),
        warnings: RefCell::default(),
        metadata: RefCell::default(),
    };
    // Several parts may have functions in one module.
    let found = MODULES.iter().filter(|(m, _)| *m == module).flat_map(|(_, f)| *f).find(|(n, _)| *n == function);
    let Some((_, handler)) = found else {
        // Credentials first, so that strangers cannot probe for functions.
        return match ctx.call(Op::Privileges) {
            Err(Stop::Denied) => Response::AccessDenied,
            _ => Response::Answer(fail("This function is unknown or not available yet.")),
        };
    };
    let answer = hooks::before(&ctx, false, module, function).and_then(|hooks| {
        let answer = handler(&ctx);
        // Documented: not after a function that failed.
        match &answer {
            Ok(data) => hooks.after(&ctx, data),
            Err(Stop::Answer(status, _)) if *status == 1 => hooks.after(&ctx, &json!({})),
            Err(_) => {}
        }
        answer
    });
    match answer {
        Ok(mut data) => {
            let mut metadata = ctx.metadata.take();
            if data.is_array() {
                // Documented for every function that returns a list.
                metadata.insert("transformed".into(), json!(1));
            }
            if let Err(m) = apply_output_controls(params, &mut data, &mut metadata) {
                return Response::Answer(fail(&m));
            }
            let unknown = params.keys().filter(|k| k.starts_with("api.") && !OUTPUT_CONTROLS.contains(k));
            let mut warnings = ctx.warnings.take();
            warnings.extend(unknown.map(|k| format!("“{k}” had no effect.")));
            let or_null = |all: Vec<String>| if all.is_empty() { Value::Null } else { json!(all) };
            let (warnings, messages) = (or_null(warnings), or_null(ctx.notes.take()));
            Response::Answer(json!({
                "data": data, "errors": null, "messages": messages, "warnings": warnings, "metadata": metadata,
                "status": 1,
            }))
        }
        Err(Stop::Denied) => Response::AccessDenied,
        Err(Stop::Message(m)) => {
            let mut answer = fail(&m);
            // Some functions have a published name for the reason.
            answer["metadata"] = ctx.metadata.take().into();
            Response::Answer(answer)
        }
        Err(Stop::Answer(status, message)) => Response::Answer(json!({
            "data": {}, "errors": null, "messages": message.map(|m| [m]), "warnings": null, "metadata": {},
            "status": status,
        })),
    }
}

/// The documented wrapper that the `uapi` command prints around an answer.
pub fn wrap(module: &str, function: &str, result: Value) -> Value {
    json!({ "apiversion": 3, "func": function, "module": module, "result": result })
}

pub fn fail(message: &str) -> Value {
    json!({ "data": null, "errors": [message], "messages": null, "warnings": null, "metadata": {}, "status": 0 })
}
