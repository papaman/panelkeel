//! Who may do what: one table for every operation of the broker.
//!
//! It answers two questions before a part of the broker sees an operation:
//! does a reseller reach the account that it touches, and does the account
//! have the feature that it belongs to? Privileges stay with the parts, which
//! ask `caller.need`. The matches have no `_` arm on purpose: a new operation
//! does not compile until somebody decides.

use crate::{
    Caller, Inner, dns as zones, domains as names, features, profile, reject, resellers, session as session_part,
    system,
};
use panelkeel_proto::{
    Failure, Op,
    accounts::Op as Account,
    apps, backup, calendars, db, delivery, dns, domains,
    external::Op as External,
    features::Op as Feature,
    files, ftp,
    hooks::{self, Op as Hook},
    integration::Op as Integration,
    lists, lookup, mail, nodes, people, personal, pg,
    plugins::Op as Plugin,
    protection, quota,
    resellers::Op as Reseller,
    security::{Op as Security, StrengthOp, TwoFactorOp, WafOp},
    server,
    session::{self, Service},
    settings, ssl, stats, transfer, web, webapps, webdisk,
};
use std::collections::BTreeSet;

/// The accounts that a caller may act on, worked out anew for every request.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Reach {
    /// Root, and resellers with the privilege "all".
    Everything,
    /// A reseller in server management: the accounts it owns. Its own account
    /// is among them only if it owns itself.
    Accounts(BTreeSet<String>),
    /// An account user.
    Own,
}

impl Caller {
    /// For what the owner of an account decides.
    pub(crate) fn manages(&self, account: &str) -> bool {
        match &self.reach {
            Reach::Everything => true,
            Reach::Accounts(all) => all.contains(account),
            Reach::Own => false,
        }
    }

    /// Also true for the caller's own account. For lists, and for what an
    /// account may do itself.
    pub(crate) fn reaches(&self, account: &str) -> bool {
        self.user == account || self.manages(account)
    }

    pub(crate) fn is_administrator(&self) -> bool {
        self.reach == Reach::Everything
    }

    /// Whether the caller may use the customer functions of this account.
    pub(crate) fn may_use(&self, account: &str) -> Result<(), Failure> {
        if self.user == account {
            return Ok(());
        }
        self.need("cpanel-api")?;
        if self.manages(account) { Ok(()) } else { no_account() }
    }
}

fn no_account<T>() -> Result<T, Failure> {
    reject("The account does not exist.")
}

enum Who<'a> {
    /// Says nothing about accounts, or only about the caller.
    Anyone,
    /// Covers many accounts. The part leaves out those that the caller does not reach.
    Listed,
    /// The whole server.
    Server,
    /// The rights of a reseller, or of all of them. Only for administrators, whose token may have
    /// `resellers::ACL` instead of "all".
    Resellers(Option<&'a str>),
    /// What the account's user may do too.
    Use(&'a str),
    /// What only the owner of the account may do.
    Manage(&'a str),
    /// Something with a name of its own: the account that has it, and the answer if there is none.
    Has(Option<String>, String),
}

struct Rule<'a> {
    who: Who<'a>,
    /// The account needs one of these.
    features: &'static [&'static str],
}

/// For customer operations that belong to no feature.
const NO_FEATURE: &[&str] = &[];

const ANYONE: Rule<'static> = Rule { who: Who::Anyone, features: NO_FEATURE };
const LISTED: Rule<'static> = Rule { who: Who::Listed, features: NO_FEATURE };
const SERVER: Rule<'static> = Rule { who: Who::Server, features: NO_FEATURE };

fn using<'a>(account: &'a str, features: &'static [&'static str]) -> Rule<'a> {
    Rule { who: Who::Use(account), features }
}

fn manage(account: &str) -> Rule<'_> {
    Rule { who: Who::Manage(account), features: NO_FEATURE }
}

/// Runs before every operation, under the lock that the operation runs under.
pub(crate) fn check<S: system::System>(p: &Inner<S>, caller: &Caller, op: &Op) -> Result<(), Failure> {
    if caller.program && matches!(op, Op::People(op) if !op.only_reads()) {
        return reject(
            "Programs of the account cannot change its users, because team users may have such programs too. \
             Do this in the panel, or as root with “--user”.",
        );
    }
    if let Some(member) = &caller.member
        && !team::allows(&p.store.state, caller, member, op, rule(p, op).features)
    {
        return reject("Your role does not open this. The owner of the account can change your roles.");
    }
    not_kept(p, caller, op)?;
    let rule = rule(p, op);
    profile::check(&p.store.state, op, rule.features)?;
    if caller.is_administrator() {
        // A token of root can have less than all privileges. Then it must not get into an account
        // that has them, with a new password or in any other way.
        let account = match &rule.who {
            Who::Use(account) | Who::Manage(account) | Who::Resellers(Some(account)) => Some(*account),
            Who::Has(owner, _) => owner.as_deref(),
            Who::Resellers(None) | Who::Anyone | Who::Listed | Who::Server => None,
        };
        if account.is_some_and(|a| resellers::has_everything(&p.store.state, a)) {
            caller.need("all")?;
        }
        return match rule.who {
            Who::Server => caller.need("all"),
            Who::Resellers(_) => caller.need(resellers::ACL),
            _ => Ok(()),
        };
    }
    let account = match &rule.who {
        Who::Use(account) | Who::Manage(account) => Some((*account).to_owned()),
        Who::Has(owner, _) => owner.clone(),
        Who::Anyone | Who::Listed | Who::Server | Who::Resellers(_) => None,
    };
    // For an account user the parts answer: `may_use` allows only the own account.
    if caller.reach != Reach::Own {
        match &rule.who {
            Who::Anyone | Who::Listed => {}
            Who::Server | Who::Resellers(_) => return Err(Failure::MissingPrivilege("all".into())),
            Who::Use(account) if caller.reaches(account) => {}
            Who::Manage(account) if caller.manages(account) => {}
            Who::Manage(account) if caller.user == *account => {
                return reject("This is your own account, so only its owner can do this.");
            }
            Who::Use(_) | Who::Manage(_) => return no_account(),
            Who::Has(owner, missing) => {
                if !owner.as_ref().is_some_and(|o| caller.reaches(o)) {
                    return reject(missing);
                }
            }
        }
    }
    if let Some(account) = account.filter(|a| !rule.features.is_empty() && caller.reaches(a))
        && !rule.features.iter().any(|f| features::has(&p.store.state, &account, f))
    {
        return reject(format!("The account does not have this feature: {}.", features::name(rule.features[0])));
    }
    Ok(())
}

/// Accounts whose mail is here for another server follow that server. Here they can only be seen and removed.
fn not_kept<S: system::System>(p: &Inner<S>, caller: &Caller, op: &Op) -> Result<(), Failure> {
    let nodes = &p.store.state.nodes;
    if !nodes.keeps_any() {
        return Ok(());
    }
    let mailbox = matches!(op, Op::Session(session::Op::SignIn | session::Op::SignOut | session::Op::Webmail));
    let sees = session_part::only_reads(op) || matches!(op, Op::RemoveAccount { .. } | Op::Nodes(_)) || mailbox;
    let own = caller.reach == Reach::Own && nodes.keeps(&caller.user) && !mailbox;
    if own || !sees && account_of(p, op).is_some_and(|a| nodes.keeps(&a)) {
        return reject("This account belongs to another server, and only its mail is here. Change it there.");
    }
    Ok(())
}

/// The account that an operation is about, if it is one.
pub(crate) fn account_of<S: system::System>(p: &Inner<S>, op: &Op) -> Option<String> {
    match rule(p, op).who {
        Who::Use(account) | Who::Manage(account) => Some(account.into()),
        Who::Has(owner, _) => owner,
        Who::Anyone | Who::Listed | Who::Server | Who::Resellers(_) => None,
    }
}

fn rule<'a, S: system::System>(p: &Inner<S>, op: &'a Op) -> Rule<'a> {
    match op {
        Op::ServerInfo | Op::Privileges | Op::CheckUsername { .. } => ANYONE,
        // The new account is the caller's own.
        Op::CreateAccount { .. } => ANYONE,
        // About the caller's own tokens.
        Op::CreateToken { .. } | Op::ListTokens | Op::RevokeTokens { .. } => ANYONE,
        // Packages have their own rules: `resellers::find_package`.
        Op::ListPackages | Op::AddPackage { .. } | Op::EditPackage { .. } | Op::RemovePackage { .. } => ANYONE,
        Op::ListAccounts { .. } | Op::AccountSummary { .. } => LISTED,
        Op::SuspendAccount { user, .. }
        | Op::UnsuspendAccount { user }
        | Op::RemoveAccount { user, .. }
        | Op::SetPassword { user, .. }
        | Op::ChangePackage { user, .. } => manage(user),
        Op::Dns(op) => zone_rule(p, op),
        Op::Ssl(op) => certificate_rule(p, op),
        Op::Db(op) => database_rule(op),
        Op::Pg(op) => postgresql_rule(op),
        Op::Domains(op) => domain_rule(p, op),
        Op::Quota(op) => match op {
            quota::Op::Status => ANYONE,
            quota::Op::Set { user, .. } | quota::Op::Read { user } | quota::Op::Modify { user, .. } => manage(user),
            quota::Op::Usage { account } => using(account, NO_FEATURE),
        },
        Op::Accounts(op) => match op {
            // About what the caller has itself, each with a privilege of its own.
            Account::UpdateToken { .. }
            | Account::FindToken { .. }
            | Account::Brand { .. }
            | Account::SetBrand { .. }
            | Account::DeleteBrand { .. }
            | Account::PublicContact
            | Account::SetPublicContact { .. }
            | Account::News
            | Account::SetNews(_)
            | Account::Saved { .. }
            | Account::Save { .. } => ANYONE,
            // Names that say nothing about accounts.
            Account::Enhancements | Account::Extensions => ANYONE,
            Account::Notices | Account::SetNotice { .. } => ANYONE,
            Account::MustChange
            | Account::Demos
            | Account::OverTraffic
            | Account::ReopenWebsites
            | Account::LogRetention => LISTED,
            Account::Log { account, what } => {
                let feature: &[&str] =
                    if *what == panelkeel_proto::accounts::Log::Ftp { &["ftpaccts"] } else { &["rawlog"] };
                using(account, feature)
            }
            Account::EnhancementsOf { account } | Account::BrandFor { account } => using(account, NO_FEATURE),
            Account::Assign { account, .. }
            | Account::Unassign { account, .. }
            | Account::SetEnhancements { account, .. }
            | Account::SetMustChange { account, .. }
            | Account::SetDemo { account, .. }
            | Account::HasDatabaseFile { account }
            | Account::Move { account, .. }
            | Account::Rename { account, .. } => manage(account),
            Account::AddEnhancement { .. }
            | Account::ChangeEnhancement { .. }
            | Account::RemoveEnhancement { .. }
            | Account::EnhancementLimits { .. }
            | Account::SetEnhancementLimit { .. }
            | Account::FreeNumber { .. }
            | Account::WriteTo { .. }
            | Account::SetRootPassword { .. }
            | Account::HomeRoots => SERVER,
        },
        Op::Session(op) => session_rule(p, op),
        Op::Mail(op) => mail_rule(op),
        Op::WebServer(panelkeel_proto::webserver::Op::Index) => ANYONE,
        Op::Setup(_) | Op::Software(_) | Op::WebServer(_) => SERVER,
        Op::Web(op) => web_rule(op),
        Op::Stats(op) => stats_rule(op),
        Op::Delivery(op) => delivery_rule(op),
        Op::MailServer(_) => SERVER,
        Op::Apps(op) => app_rule(op),
        Op::Leech(op) => using(op.account(), &["leechprotect"]),
        Op::Terminal(op) => using(op.account(), &["ssh"]),
        Op::WebApps(op) => web_app_rule(op),
        Op::Backup(op) => backup_rule(op),
        Op::Transfer(op) => match op {
            // The same as a full backup, which the account can also make and carry away.
            transfer::Op::Send { account, .. } | transfer::Op::Sent { account, .. } => using(account, &["backup"]),
            transfer::Op::Identify { .. }
            | transfer::Op::Create(_)
            | transfer::Op::Try(_)
            | transfer::Op::Name { .. }
            | transfer::Op::Analyze { .. }
            | transfer::Op::SignIn { .. }
            | transfer::Op::Enqueue { .. }
            | transfer::Op::Start { .. }
            | transfer::Op::Pause { .. }
            | transfer::Op::Abort { .. }
            | transfer::Op::Sessions { .. }
            | transfer::Op::Remote { .. }
            | transfer::Op::Log { .. }
            | transfer::Op::Switch { .. }
            | transfer::Op::Undo { .. }
            | transfer::Op::Fingerprint
            | transfer::Op::Overview
            | transfer::Op::Readdress { .. } => SERVER,
        },
        Op::Lists(op) => list_rule(op),
        Op::Lookup(op) => lookup_rule(op),
        Op::Settings(settings::Op::ForWeb | settings::Op::ForPackages) => ANYONE,
        // What this server is, and its partners, with their logins.
        Op::Nodes(nodes::Op::Distribute { account, alias: None }) => manage(account),
        Op::Profile(_) | Op::Nodes(_) => SERVER,
        Op::Settings(
            settings::Op::List
            | settings::Op::Get { .. }
            | settings::Op::Set { .. }
            | settings::Op::Restore { .. }
            | settings::Op::Take(_),
        ) => SERVER,
        // What a function's caller may do around it. The rest runs programs as root.
        Op::Hooks(op) => match op {
            Hook::Before(hooks::Function { account, .. }) => using(account, NO_FEATURE),
            // Whoever has the ticket.
            Hook::After { .. } => ANYONE,
            // Nothing runs if the caller may not use the function.
            Hook::BeforeServer(_) => ANYONE,
            Hook::List
            | Hook::Describe { .. }
            | Hook::Add(_)
            | Hook::Remove { .. }
            | Hook::Edit { .. }
            | Hook::Reorder { .. }
            | Hook::Raise { .. } => SERVER,
        },
        Op::Plugins(op) => match op {
            // Each plugin has privileges or a feature of its own, which the part checks.
            Plugin::Menu | Plugin::Icon { .. } | Plugin::Page(_) => ANYONE,
            Plugin::Items
            | Plugin::Install { .. }
            | Plugin::Uninstall { .. }
            | Plugin::Applications
            | Plugin::Register { .. }
            | Plugin::Unregister { .. } => SERVER,
        },
        Op::Server(op) => match op {
            server::Op::Overview { account } => using(account, NO_FEATURE),
            // Nothing about accounts. The part asks for the privileges "status" and "restart".
            server::Op::Services { .. }
            | server::Op::Disks
            | server::Op::NeedsReboot
            | server::Op::Restart { .. }
            | server::Op::Configure { .. } => ANYONE,
            // Programs show their users.
            server::Op::Health
            | server::Op::MonitorAll
            | server::Op::Reboot { .. }
            | server::Op::Identity
            | server::Op::SetHostname { .. }
            | server::Op::SetTimeZone { .. }
            | server::Op::SetResolvers { .. }
            | server::Op::Addresses
            | server::Op::AddAddresses { .. }
            | server::Op::RemoveAddress { .. }
            | server::Op::SetPublicAddress { .. }
            | server::Op::MoveAccount { .. }
            | server::Op::SharedAddress { .. }
            | server::Op::Events
            | server::Op::SetImportance { .. }
            | server::Op::TestMessage
            | server::Op::Log { .. }
            | server::Op::SetDebugLog { .. } => SERVER,
        },
        Op::Ipv6(_) => SERVER,
        Op::Resellers(op) => match op {
            // The part refuses an owner or reseller status from anyone but an administrator.
            Reseller::CreateAccount { .. } | Reseller::Read { user: None } => ANYONE,
            Reseller::Owned { account } => using(account, NO_FEATURE),
            Reseller::List | Reseller::SavedLists => Rule { who: Who::Resellers(None), features: NO_FEATURE },
            Reseller::Read { user: Some(user) }
            | Reseller::Add { user, own_itself: false }
            | Reseller::SetLimits { user, .. }
            | Reseller::UseList { user, .. } => Rule { who: Who::Resellers(Some(user)), features: NO_FEATURE },
            Reseller::SetOwner { .. }
            | Reseller::Add { own_itself: true, .. }
            | Reseller::Remove { .. }
            | Reseller::SetPrivileges { .. }
            | Reseller::SetPackage { .. }
            | Reseller::SetNameServers { .. }
            | Reseller::SetAddresses { .. }
            | Reseller::SetMainAddress { .. }
            | Reseller::SaveList { .. } => SERVER,
        },
        Op::Security(op) => security_rule(op),
        Op::Protection(op) => protection_rule(op),
        Op::People(op) => people_rule(op),
        Op::WebDisk(op) => webdisk_rule(op),
        Op::Calendars(op) => calendar_rule(op),
        // `session::gate` leaves these to the logins that they are for.
        Op::Dav { .. } => ANYONE,
        Op::Files(op) => using(&op.account, file_features(&op.work)),
        Op::Mailbox(op) => match op {
            panelkeel_proto::mailbox::Op::Factors { account }
            | panelkeel_proto::mailbox::Op::ForgetFactor { account, .. } => using(account, &["popaccts"]),
            // About the caller, who must have a mailbox.
            _ => ANYONE,
        },
        Op::Personal(op) => personal_rule(op),
        Op::External(op) => match op {
            External::Buttons { .. } | External::Begin { .. } | External::Finish { .. } | External::Connect { .. } => {
                ANYONE
            }
            External::Own { user } | External::RemoveOwn { user, .. } => using(user, NO_FEATURE),
            // The part answers for each login.
            External::Links | External::Link { .. } | External::Unlink { .. } => LISTED,
            External::Providers
            | External::Add { .. }
            | External::Remove { .. }
            | External::SetClient { .. }
            | External::SetDisplay { .. }
            | External::Enable { .. }
            | External::Check => SERVER,
        },
        Op::Integration(op) => match op {
            Integration::SetLink { user, .. }
            | Integration::SetToken { user, .. }
            | Integration::Link { user, .. }
            | Integration::Links { user }
            | Integration::RemoveLink { user, .. }
            | Integration::SetGroup { user, .. }
            | Integration::Groups { user }
            | Integration::RemoveGroup { user, .. } => manage(user),
            // Of the caller's own menu.
            Integration::Open { .. } | Integration::Icon { .. } => ANYONE,
            // Each has their own.
            Integration::SaveApplication { .. }
            | Integration::Application { .. }
            | Integration::Applications
            | Integration::RemoveApplication { .. } => ANYONE,
        },
        Op::Cron(op) => using(&op.account, &["cron"]),
        Op::Ftp(op) => ftp_rule(op),
        Op::SshPort => ANYONE,
        Op::Features(op) => match op {
            // Lists have their own rules, like packages.
            Feature::Known
            | Feature::Lists
            | Feature::ReadList { .. }
            | Feature::WriteList { .. }
            | Feature::DeleteList { .. } => ANYONE,
            Feature::OfAccount { account } => using(account, NO_FEATURE),
            Feature::Explain { user } | Feature::SetOverrides { user, .. } => manage(user),
        },
    }
}

/// The account that has the zone. Root's own zones count as belonging to nobody.
fn zone<'a, S: system::System>(p: &Inner<S>, name: &str) -> Rule<'a> {
    Rule { who: Who::Has(zones::owner(&p.store.state, name), zones::missing(name)), features: NO_FEATURE }
}

fn zone_rule<'a, S: system::System>(p: &Inner<S>, op: &'a dns::Op) -> Rule<'a> {
    use dns::Op::*;
    match op {
        ListZones => LISTED,
        Dynamic(op) => {
            use panelkeel_proto::dynamic::Op::*;
            match op {
                List { account }
                | Create { account, .. }
                | Delete { account, .. }
                | Renew { account, .. }
                | Describe { account, .. } => using(account, &[zones::dynamic::FEATURE]),
                // The secret says which account, and `dynamic::owner` checks the feature.
                Call => ANYONE,
            }
        }
        // Of the caller's own reseller, or else of the server.
        NameServers => ANYONE,
        SetNameServers(_)
        | SetTtl { .. }
        | CleanUp
        | NameServerReport
        | Partner(_)
        | Templates
        | SetTemplate { .. } => SERVER,
        ZoneText { zone: name } => zone(p, name),
        // The part itself leaves out what the caller does not reach.
        Authority { account: None, .. } => LISTED,
        Authority { account: Some(account), .. } | UsualNames { account, .. } => using(account, NO_FEATURE),
        ResetOwnZone { account, .. } => using(account, &["zoneedit"]),
        AddZone { owner: Some(owner), .. } => using(owner, NO_FEATURE),
        AddZone { owner: None, .. } => ANYONE,
        RemoveZone { zone: name } | ResetZone { zone: Some(name), .. } => zone(p, name),
        // The part also compares the owner if both are given.
        ResetZone { zone: None, owner: Some(owner) } => using(owner, NO_FEATURE),
        ResetZone { zone: None, owner: None } => ANYONE,
        ParseZone { account: None, zone: name }
        | Records { account: None, zone: name, .. }
        | EditZone { account: None, zone: name, .. } => zone(p, name),
        Signing { account: None, zone: name } | ChangeSigning { account: None, zone: name, .. } => zone(p, name),
        Signing { account: Some(account), .. } | ChangeSigning { account: Some(account), .. } => {
            using(account, &["zoneedit"])
        }
        PrivateKey { .. } => SERVER,
        ParseZone { account: Some(account), .. } => using(account, &["zoneedit", "changemx"]),
        Records { account: Some(account), only_mx: true, .. } => using(account, &["changemx", "zoneedit"]),
        Records { account: Some(account), only_mx: false, .. } => using(account, &["zoneedit"]),
        EditZone { account: Some(account), add, edit, remove, .. } => {
            let mail_only =
                remove.is_empty() && add.iter().chain(edit).all(|r| r.record_type.eq_ignore_ascii_case("MX"));
            using(account, if mail_only { &["changemx", "zoneedit"] } else { &["zoneedit"] })
        }
    }
}

fn domain_rule<'a, S: system::System>(p: &Inner<S>, op: &'a domains::Op) -> Rule<'a> {
    use domains::Op::*;
    let has = |owner, name: &str| Rule { who: Who::Has(owner, names::missing(name)), features: NO_FEATURE };
    match op {
        List { account: Some(account) } => using(account, NO_FEATURE),
        List { account: None } => LISTED,
        AddSubdomain { account: Some(account), .. } => using(account, &["subdomains"]),
        AddSubdomain { account: None, name, .. } => {
            Rule { who: Who::Has(names::owner_of_parent(p, name), names::NO_PARENT.into()), features: NO_FEATURE }
        }
        AddAlias { account, on: None, .. } => using(account, &["parkeddomains"]),
        AddAlias { account, on: Some(_), .. } | AddAddon { account, .. } => using(account, &["addondomains"]),
        Remove { account: Some(account), domain, .. } => using(account, names::feature_of(p, account, domain)),
        Remove { account: None, domain, .. } => has(names::owner_of(p, domain), domain),
        // Without a feature for the main domain, so that no team user can change it.
        Rename { account, domain, .. } => using(account, names::feature_of(p, account, domain)),
        SetDocroot { account, .. } => using(account, &["subdomains", "addondomains"]),
        // Not for customers: it needs the privilege "cpanel-api".
        SetMainDocroot { account, .. } => using(account, NO_FEATURE),
        AddRedirect { account, .. } | RemoveRedirect { account, .. } => using(account, &["redirects"]),
    }
}

fn certificate_rule<'a, S: system::System>(p: &Inner<S>, op: &'a ssl::Op) -> Rule<'a> {
    use ssl::Op::*;
    const INSTALL: &[&str] = &["sslinstall"];
    const STORE: &[&str] = &["sslmanager", "sslinstall"];
    const AUTO: &[&str] = &["autossl"];
    let site = |domain: &str| Rule {
        who: Who::Has(names::owner_of_site(p, domain), crate::ssl::NO_SITE.into()),
        features: NO_FEATURE,
    };
    match op {
        Install { account: Some(account), .. } | Uninstall { account: Some(account), .. } => using(account, INSTALL),
        Install { account: None, domain, .. } | Uninstall { account: None, domain } => site(domain),
        Best { account: Some(account), .. } => using(account, STORE),
        Best { account: None, .. } => LISTED,
        // The screens for domains and the overview also show these.
        Hosts { account: Some(account) } => using(account, NO_FEATURE),
        Hosts { account: None } | HostParts | Certificates { account: None, .. } => LISTED,
        Certificates { account: Some(account), .. }
        | AddCertificate { account, .. }
        | RemoveCertificate { account, .. }
        | Keys { account }
        | CreateKey { account, .. }
        | AddKey { account, .. }
        | RemoveKey { account, .. }
        | Requests { account }
        | CreateRequest { account, .. }
        | RemoveRequest { account, .. }
        | Show { account: Some(account), .. }
        | ShowKey { account, .. }
        | ShowRequest { account, .. }
        | Rename { account, .. }
        | SelfSign { account, .. }
        | Chain { account, .. }
        | SetKeyType { account, .. } => using(account, STORE),
        // The account's facts also name it.
        KeyType { account } => using(account, NO_FEATURE),
        RebuildMail { account: Some(account), .. } => using(account, INSTALL),
        CheckHttp { account, .. } | CheckDns { account, .. } => {
            using(account, &["autossl", "sslinstall", "sslmanager"])
        }
        ServiceName { account: Some(account), .. } | Foreign { account: Some(account), .. } => {
            using(account, NO_FEATURE)
        }
        Show { account: None, .. } | RebuildMail { account: None, .. } | Foreign { account: None, .. } => LISTED,
        // Names of this server and its certificate, which everybody can see from outside.
        ServiceName { account: None, .. } => ANYONE,
        // Makes something new and stores nothing.
        Generate { .. } => ANYONE,
        AutoCheck { user: Some(user) } | AutoExclude { user, .. } => using(user, AUTO),
        AutoProblems { user: Some(user), .. }
        | AutoExcluded { user }
        | AutoStatus { user, .. }
        | AutoProgress { user } => using(user, NO_FEATURE),
        AutoCheck { user: None }
        | AutoProblems { user: None, .. }
        | AutoProvider
        | Agent(_)
        | Items
        | ShowGenerated { .. }
        | RemoveGenerated { .. }
        | Enqueue(_)
        | AutoSchedule
        | AutoLogs
        | AutoLog { .. }
        | AutoOptions
        | SetAutoOptions { .. }
        | AutoRegister { .. } => SERVER,
    }
}

fn database_rule(op: &db::Op) -> Rule<'_> {
    use db::Op::*;
    match op {
        Everything
        | Server { account: None }
        | RenameDatabase { account: None, .. }
        | RenameUser { account: None, .. }
        | SetPassword { account: None, .. }
        | ChangeSettings { .. }
        | SetRootPassword { .. }
        | Advice
        | Settings
        | Servers
        | AddServer { .. }
        | AddServerOverSsh { .. }
        | EditServer { .. }
        | RemoveServer { .. }
        | TestServer { .. }
        | UseServer { .. }
        | ServerChange
        | Versions
        | StartUpgrade { .. }
        | UpgradeStatus { .. }
        | Processes
        | Unowned
        | Adopt { .. }
        | CommonHosts
        | SetCommonHosts { .. } => SERVER,
        // An administrator's question about one account.
        Server { account: Some(account) } | Overview { account } => using(account, NO_FEATURE),
        RenameDatabase { account: Some(account), .. }
        | RenameUser { account: Some(account), .. }
        | SetPassword { account: Some(account), .. }
        | Restrictions { account }
        | Databases { account }
        | Users { account }
        | CreateDatabase { account, .. }
        | DeleteDatabase { account, .. }
        | CreateUser { account, .. }
        | DeleteUser { account, .. }
        | Privileges { account, .. }
        | SetPrivileges { account, .. }
        | Reapply { account }
        | Check { account, .. }
        | Routines { account, .. }
        | DumpSchema { account, .. }
        | Setup { account, .. } => using(account, &["mysql"]),
        Hosts { account } | AddHost { account, .. } | SetHostNote { account, .. } | RemoveHost { account, .. } => {
            using(account, &["remotemysql"])
        }
        OpenTool { account, tool: db::Tool::PhpMyAdmin } => using(account, &["phpmyadmin"]),
        // It opens both kinds of databases.
        OpenTool { account, tool: db::Tool::Adminer } => using(account, &["mysql", "postgres"]),
        // Keeps an open tool alive. The tool was allowed when it was opened.
        ToolInUse { account } => using(account, NO_FEATURE),
    }
}

fn postgresql_rule(op: &pg::Op) -> Rule<'_> {
    use pg::Op::*;
    match op {
        Everything
        | RenameDatabase { account: None, .. }
        | RenameUser { account: None, .. }
        | SetPassword { account: None, .. } => SERVER,
        RenameDatabase { account: Some(account), .. }
        | RenameUser { account: Some(account), .. }
        | SetPassword { account: Some(account), .. }
        | Restrictions { account }
        | Databases { account }
        | Users { account }
        | CreateDatabase { account, .. }
        | DeleteDatabase { account, .. }
        | CreateUser { account, .. }
        | DeleteUser { account, .. }
        | Access { account, .. }
        | Reapply { account } => using(account, &["postgres"]),
    }
}

fn session_rule<'a, S: system::System>(p: &Inner<S>, op: &'a session::Op) -> Rule<'a> {
    use session::Op::*;
    match op {
        // A mailbox opens only itself: `session::gate`.
        WhoAmI | SignIn | SignOut | Webmail | HasWebmail => ANYONE,
        Account { user } | ListSessions { user } => using(user, NO_FEATURE),
        // Whoever must change it can, even without the tool.
        ChangePassword { user, .. } if p.store.state.account_part.must_change.contains(user) => using(user, NO_FEATURE),
        ChangePassword { user, .. } => using(user, &["password"]),
        CreateAddress { service: Service::Customer, user, .. } => using(user, NO_FEATURE),
        CreateAddress { service: Service::Admin, user, .. } if user != "root" => {
            Rule { who: Who::Resellers(Some(user)), features: NO_FEATURE }
        }
        CreateAddress { service: Service::Admin | Service::Mail, .. } => SERVER,
        CreateMailAddress { account: Some(account), .. } => using(account, &["popaccts"]),
        CreateMailAddress { account: None, login, .. } => {
            Rule { who: Who::Has(p.mailbox_owner(login), "There is no such mailbox.".into()), features: NO_FEATURE }
        }
        CreateToken { user, .. } | ListTokens { user } | RenameToken { user, .. } | RevokeToken { user, .. } => {
            using(user, &["apitokens"])
        }
    }
}

fn protection_rule(op: &protection::Op) -> Rule<'_> {
    use protection::Op::*;
    match op {
        GreylistDomains { account } | SetGreylistDomains { account, .. } => using(account, &["greylist"]),
        ScanAreas { account }
        | StartScan { account, .. }
        | StopScan { account }
        | ScanStatus { account }
        | Disinfect { account, .. } => using(account, &["clamavconnector_scan"]),
        WaitingBoxes { account } | SetWaiting { account, .. } | Waiting { account, .. } => {
            using(account, &["boxtrapper"])
        }
        Greylist
        | SetGreylist(_)
        | GreylistEntries
        | TrustHosts { .. }
        | DistrustHosts { .. }
        | SetProviders { .. }
        | Viruses
        | SetViruses { .. }
        | SetScanAreas { .. }
        | RuleSets
        | PreviewRuleSet { .. }
        | AddRuleSet { .. }
        | UpdateRuleSet { .. }
        | RemoveRuleSet { .. }
        | FollowRuleSet { .. }
        | ReportRule { .. }
        | Advice
        | RestrictRoot { .. }
        | AllowRoot
        | Hardening
        | Harden { .. }
        | SetAdministrator { .. }
        | PortRules
        | SetPortRules { .. } => SERVER,
    }
}

fn security_rule(op: &Security) -> Rule<'_> {
    const TWO_FACTOR: &[&str] = &["twofactorauth"];
    const FIREWALL: &[&str] = &["modsecurity"];
    match op {
        Security::Guard(_) => SERVER,
        Security::TwoFactor(op) => match op {
            TwoFactorOp::Policy | TwoFactorOp::Issuer => ANYONE,
            TwoFactorOp::SetPolicy(_) | TwoFactorOp::SetIssuer(_) => SERVER,
            // About the caller.
            TwoFactorOp::Generate { user: None } | TwoFactorOp::Set { user: None, .. } => ANYONE,
            TwoFactorOp::Generate { user: Some(user) } | TwoFactorOp::Set { user: Some(user), .. } => {
                using(user, TWO_FACTOR)
            }
            // Whoever has it can see it and turn it off, also after the feature went away.
            TwoFactorOp::RemoveOwn { user } | TwoFactorOp::List { user: Some(user) } => using(user, NO_FEATURE),
            // The part answers for each name.
            TwoFactorOp::Remove { .. } | TwoFactorOp::List { user: None } => LISTED,
        },
        Security::Strength(StrengthOp::Measure(_) | StrengthOp::Read) => ANYONE,
        Security::Strength(StrengthOp::Set(_)) => SERVER,
        Security::Waf(op) => match op {
            WafOp::Installed => ANYONE,
            WafOp::Domains { user } | WafOp::SetDomains { user, .. } => using(user, FIREWALL),
            WafOp::Settings
            | WafOp::Set(_)
            | WafOp::Files
            | WafOp::Rules { .. }
            | WafOp::Activate { .. }
            | WafOp::ActivateVendor { .. }
            | WafOp::Check(_)
            | WafOp::Text(_)
            | WafOp::AddRule { .. }
            | WafOp::EditRule { .. }
            | WafOp::CloneRule { .. }
            | WafOp::SwitchRule { .. }
            | WafOp::SetText { .. }
            | WafOp::Deploy(_)
            | WafOp::Discard(_)
            | WafOp::Log => SERVER,
        },
        Security::Block { user, .. } => using(user, &["ipdeny"]),
        Security::Shell { user, set: None } => using(user, NO_FEATURE),
        Security::Shell { user, set: Some(_) } => manage(user),
    }
}

fn backup_rule(op: &backup::Op) -> Rule<'_> {
    use backup::Op::*;
    match op {
        Archives { account }
        | BackUpAccount { account, .. }
        | Progress { account }
        | ForgetProgress { account }
        | RestorePart { account, .. }
        | Folder { account, .. }
        | Versions { account, .. }
        | RestoreFile { account, .. }
        | Download { account, .. }
        | SiteBackups { account }
        | BackUpSite { account, .. }
        | RestoreSite { account, .. }
        | ExtractSite { account, .. }
        | DeleteSiteBackups { account, .. }
        | SiteSpace { account, .. }
        | SiteJobs { account }
        | StopSiteJob { account, .. }
        | ForgetSiteJobs { account, .. } => using(account, &["backup"]),
        // Those that name an account are not for its reseller either. They use folders of root,
        // and an archive decides itself which limits, privileges and owner its account gets.
        // The part leaves out what the caller does not manage, and asks for the privilege.
        Convert(_) => LISTED,
        Settings
        | ChangeSettings(_)
        | Run { .. }
        | Accounts
        | SetAccount { .. }
        | Sets
        | Destinations
        | AddDestination(_)
        | ChangeDestination(_)
        | RemoveDestination { .. }
        | ValidateDestination { .. }
        | Transfers
        | Sent
        | Pack { .. }
        | QueueRestore(_)
        | StartRestores
        | ClearRestores(_)
        | RestoreArchive { .. }
        | Jobs { .. }
        | Log { .. }
        | Agent(_) => SERVER,
    }
}

fn mail_rule(op: &mail::Op) -> Rule<'_> {
    use mail::Op::*;
    match op {
        // Everything about mail in one answer, so any of its tools needs it.
        Overview { account } => using(account, features::MAIL),
        Usage { account, .. } | Folders { account, .. } | Expunge { account, .. } => {
            using(account, &["popaccts", "email_disk_usage"])
        }
        AddMailbox { account, .. }
        | DeleteMailbox { account, .. }
        | ChangeMailbox { account, .. }
        | CheckPassword { account, .. }
        | Held { account, .. }
        | EndSessions { account }
        | SendSettings { account, .. } => using(account, &["popaccts"]),
        AddForwarders { account, .. } | DeleteForwarder { account, .. } => using(account, &["forwarders"]),
        SetDefault { account, .. } => using(account, &["defaultaddress"]),
        ForwardDomain { account, .. } => using(account, &["emaildomainfwd"]),
        SetResponder { account, .. } => using(account, &["autoresponders"]),
        StoreFilter { account, .. }
        | ChangeFilter { account, .. }
        | OrderFilters { account, .. }
        | TryFilters { account, .. } => using(account, &["blockers"]),
        SetSpam { account, change: mail::SpamChange::Folder(_) } => using(account, &["spambox"]),
        SetSpam { account, .. } | ClearSpam { account } | SpamTests { account } => using(account, &["spamassassin"]),
        SetRouting { account, .. } => using(account, &["changemx"]),
        SetRedirects { account: Some(account), .. } => using(account, &["changemx"]),
        Domains { account: Some(account), .. } | CheckDomains { account: Some(account), .. } => {
            using(account, &["emailauth"])
        }
        Archives { account } | SetArchives { account, .. } => using(account, &["emailarchive"]),
        SetAccountOutgoing { account, .. } => manage(account),
        Domains { account: None, .. }
        | SetRedirects { account: None, .. }
        | WriteFiles
        | CheckDomains { account: None, .. }
        | ForwardUser { .. }
        | UserForward { .. }
        | Queue
        | Reapply { .. }
        | RepairFiles { .. }
        | DefaultDmarc
        | SetDefaultDmarc(_) => SERVER,
    }
}

fn web_rule(op: &web::Op) -> Rule<'_> {
    use web::{Op::*, Scope};
    match op {
        Versions => ANYONE,
        // Statistics and logs also need the names of the websites.
        Websites { account: Some(account) } => using(account, NO_FEATURE),
        // The part asks for the privilege "all" if this changes a pool.
        Choose { account: Some(account), .. } => using(account, &["multiphp"]),
        ReadSettings { scope } | WriteSettings { scope, .. } | ChangeSettings { scope, .. } => match scope {
            Scope::Version(_) => SERVER,
            Scope::Account(account) | Scope::Website { account, .. } => using(account, &["multiphp_ini_editor"]),
        },
        Hotlinks { account } | SetHotlinks { account, .. } => using(account, &["hotlink"]),
        PhpEndings { account } | SetPhpEnding { account, .. } => using(account, &["handlers"]),
        SetDefault { .. }
        | Websites { account: None }
        | Choose { account: None, .. }
        | ReadPool { .. }
        | WritePool { .. }
        | Memory => SERVER,
    }
}

fn stats_rule(op: &stats::Op) -> Rule<'_> {
    use stats::Op::*;
    match op {
        Traffic { account } => using(account, &["bandwidth"]),
        TrafficOfAll { .. } => LISTED,
        Limit { user, .. } => manage(user),
        Visits { account, .. } | Counting { account } | SetCounting { account, .. } => using(account, &["awstats"]),
        Visitors { account, .. } => using(account, &["lastvisits"]),
        WebErrors { account, .. } | ErrorFiles { account, .. } | ErrorFile { account, .. } => {
            using(account, &["errlog"])
        }
        ArchiveSettings { account }
        | SetArchive { account, .. }
        | Archives { account }
        | DeleteArchive { account, .. } => using(account, &["rawlog"]),
    }
}

fn delivery_rule(op: &delivery::Op) -> Rule<'_> {
    use delivery::Op::*;
    const TRACE: &[&str] = &["emailtrace"];
    match op {
        Search { account: Some(account), .. }
        | Senders { account: Some(account), .. }
        | Trace { account: Some(account), .. } => using(account, TRACE),
        // An administrator's question about one account.
        Recipients { account, .. } => using(account, NO_FEATURE),
        Search { account: None, .. } | Senders { account: None, .. } | Pairs { .. } | Trace { account: None, .. } => {
            LISTED
        }
        Summary { .. } => SERVER,
    }
}

fn lookup_rule(op: &lookup::Op) -> Rule<'_> {
    use lookup::Op::*;
    match op {
        // Public DNS tells it to everyone. Undocumented: no privilege is named for the server's functions.
        Name { .. } => ANYONE,
        Local { account, .. } | NameServers { account, .. } => using(account, NO_FEATURE),
        Route { account } => using(account, &["nettools"]),
        Pointers { account: Some(account), .. } => using(account, &["emailauth"]),
        Pointers { account: None, .. } | RememberPointers | Obstacles => SERVER,
    }
}

fn list_rule(op: &lists::Op) -> Rule<'_> {
    use lists::Op::*;
    match op {
        Names { account }
        | List { account }
        | Create { account, .. }
        | Delete { account, .. }
        | Change { account, .. }
        | Members { account, .. }
        | AddMembers { account, .. }
        | RemoveMember { account, .. }
        | SetMember { account, .. }
        | Waiting { account, .. }
        | DecidePost { account, .. }
        | DecideMember { account, .. }
        | Delegates { account, .. }
        | ChangeDelegates { account, .. } => using(account, &["lists"]),
    }
}

fn web_app_rule(op: &webapps::Op) -> Rule<'_> {
    use webapps::{Op::*, Work::*};
    match op {
        Own { account, work } => match work {
            // Documented: others must be able to ask without the feature.
            HasFeature | Domains => using(account, NO_FEATURE),
            Available
            | List
            | Stage(_)
            | Configure { .. }
            | Deploy { .. }
            | Turn { .. }
            | SetMode { .. }
            | Delete { .. }
            | Log { .. }
            | Diagnose { .. } => using(account, &["webapp"]),
        },
        All { .. } | Versions | SetVersions { .. } | Health | SetHealth(_) | Flapping { .. } => SERVER,
    }
}

fn app_rule(op: &apps::Op) -> Rule<'_> {
    use apps::Op::*;
    use panelkeel_proto::keyring::Work as Key;
    match op {
        Sites { account }
        | FindSites { account }
        | InspectSite { account, .. }
        | InstallSite { account, .. }
        | UpdateSite { account, .. }
        | SignInToSite { account, .. }
        | CopySite { account, .. }
        | RemoveSite { account, .. } => using(account, &["wordpress"]),
        Repositories { account }
        | CreateRepository { account, .. }
        | UpdateRepository { account, .. }
        | ReadRepository { account, .. }
        | ForgetRepository { account, .. }
        | Deploy { account, .. }
        | Deployments { account } => using(account, &["version_control"]),
        Apps { account }
        | RegisterApp { account, .. }
        | EditApp { account, .. }
        | UnregisterApp { account, .. }
        | RestartApp { account, .. }
        | InstallPackages { account, .. }
        | AppLog { account, .. } => using(account, &["passengerapps"]),
        Libraries { account, language }
        | FindLibraries { account, language, .. }
        | InstallLibrary { account, language, .. }
        | RemoveLibrary { account, language, .. } => match language {
            apps::Language::Perl => using(account, &["modules-perl"]),
            apps::Language::Php => using(account, &["modules-php-pear"]),
        },
        Keys { account, work } => match work {
            Key::CheckHost { .. } | Key::AddHost { .. } | Key::ForgetHost { .. } => {
                using(account, &["ssh", "version_control"])
            }
            _ => using(account, &["pgp"]),
        },
        // The work of all of them.
        Jobs { account } | JobLog { account, .. } | CancelJob { account, .. } => using(
            account,
            &["wordpress", "version_control", "passengerapps", "webapp", "modules-perl", "modules-php-pear"],
        ),
    }
}

fn file_features(work: &files::Work) -> &'static [&'static str] {
    use files::{Work::*, folders::Work as Folder, tools::Work as Tool};
    match work {
        // Never asked for in this way: `Panel::work_on_files`.
        Dav(_) => &["webdisk"],
        List { .. }
        | Info { .. }
        | Complete { .. }
        | Resolve { .. }
        | Search { .. }
        | Save { .. }
        | MakeFile { .. }
        | Read { .. }
        | View { .. }
        | Look { .. }
        | MakeDir { .. }
        | Copy { .. }
        | Move { .. }
        | Permissions { .. }
        | Compress { .. }
        | Extract { .. }
        | Trash { .. }
        | Restore { .. }
        | EmptyTrash { .. }
        | Receive
        | Link { .. }
        | DeleteTrashed { .. }
        | Place { .. }
        | Send { .. } => &["filemanager"],
        // Also to delete the folder of an FTP account with it. A login there can do the same.
        Delete { .. } => &["filemanager", "ftpaccts"],
        Prepare { .. } | Measure { .. } => &["ftpaccts"],
        CountFiles { .. } | Scan { .. } | Cure { .. } => &["clamavconnector_scan"],
        Folder(Folder::Look { .. } | Folder::LookAround { .. }) => &["webprotect", "indexmanager"],
        Folder(Folder::List { .. }) => &["indexmanager"],
        Folder(_) => &["webprotect"],
        Key(_) => &["ssh"],
        Tool(Tool::Sizes { .. }) => &["diskusageviewer", "filemanager"],
        Tool(
            Tool::ImageSize { .. } | Tool::ConvertImage { .. } | Tool::ResizeImage { .. } | Tool::Thumbnails { .. },
        ) => &["cpanelpro_images"],
        Tool(Tool::Types { .. } | Tool::AddType { .. } | Tool::RemoveType { .. }) => &["mime"],
        Tool(Tool::Compressed { .. } | Tool::SetCompressed { .. }) => &["optimizewebsite"],
        // What any screen or plugin remembers.
        Tool(Tool::Values { .. } | Tool::SetValues { .. } | Tool::Scope { .. } | Tool::SetScope { .. }) => NO_FEATURE,
        Tool(Tool::MysqlUser) => &["mysql"],
        Tool(_) => &["filemanager"],
    }
}

fn personal_rule(op: &personal::Op) -> Rule<'_> {
    use personal::Op::*;
    match op {
        Contacts { account } | Notices { account } => using(account, NO_FEATURE),
        SetContacts { account, .. } | SetNotices { account, .. } => using(account, &["updatecontact"]),
        SetLanguage { account, .. } => using(account, &["setlang"]),
        LastSignIn { account } | News { account, .. } | CacheId { account, .. } => using(account, NO_FEATURE),
    }
}

fn people_rule(op: &people::Op) -> Rule<'_> {
    use people::Op::*;
    match op {
        Team { account }
        | AddMember { account, .. }
        | ChangeMember { account, .. }
        | RemoveMember { account, .. }
        | SuspendMember { account, .. }
        | History { account } => using(account, &["team_manager"]),
        SendLink { account, .. } => using(account, &["team_manager", "user_manager"]),
        // About the caller.
        Me | ChangeMe { .. } | Roles => ANYONE,
        Users { account }
        | AddUser { account, .. }
        | ChangeUser { account, .. }
        | RemoveUser { account, .. }
        | Link { account, .. }
        | Unlink { account, .. }
        | Dismiss { account, .. } => using(account, &["user_manager"]),
        // Whoever has the link.
        WhoseLink { .. } | UseLink { .. } => ANYONE,
    }
}

fn webdisk_rule(op: &webdisk::Op) -> Rule<'_> {
    use webdisk::Op::*;
    match op {
        List { account }
        | Add { account, .. }
        | Delete { account, .. }
        | Password { account, .. }
        | Digest { account, .. }
        | Dir { account, .. }
        | Permissions { account, .. } => using(account, &["webdisk"]),
        Encryption => ANYONE,
    }
}

fn calendar_rule(op: &calendars::Op) -> Rule<'_> {
    use calendars::Op::*;
    match op {
        Users { account }
        | Share { account, .. }
        | Unshare { account, .. }
        | SetCommon { account, .. }
        | Work { account, .. } => using(account, &["caldavcarddav"]),
        // Only for a login of this service: `session::gate`.
        Mine => ANYONE,
    }
}

fn ftp_rule(op: &ftp::Op) -> Rule<'_> {
    use ftp::Op::*;
    match op {
        Server => ANYONE,
        List { account }
        | Add { account, .. }
        | Delete { account, .. }
        | Password { account, .. }
        | Quota { account, .. }
        | Dir { account, .. }
        | Sessions { account }
        | End { account, .. } => using(account, &["ftpaccts"]),
        Visitors { account, .. } => using(account, &["anonftp"]),
    }
}

pub(crate) mod mailbox;
mod team;
pub(crate) use team::opened_by;
#[cfg(test)]
mod tests;
