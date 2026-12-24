//! What a team user may do. Nothing is open unless this file says so: an
//! operation with a feature needs a role that opens the feature, and one
//! without a feature needs a line in [`open_without_feature`].

use crate::people::Member;
use crate::{Caller, features, store::State};
use panelkeel_proto::external::Op as External;
use panelkeel_proto::files::{self, Work, tools::Work as Tool};
use panelkeel_proto::people::{Op as People, Role};
use panelkeel_proto::personal::Op as Personal;
use panelkeel_proto::plugins::Op as Plugin;
use panelkeel_proto::security::{Op as Security, StrengthOp, TwoFactorOp, WafOp};
use panelkeel_proto::{Op, accounts, backup, db, dns, domains, features as feature, ftp, hooks, mail, quota};
use panelkeel_proto::{resellers, server, session, ssl, web};

/// Documented: an administrator of the team opens everything except these. Undocumented: "updatecontact". It holds
/// the warnings that tell the owner about a stranger in the account.
const OWNER_ONLY: &[&str] = &["caldavcarddav", "team_manager", "updatecontact", "user_manager"];
const DATABASE: &[&str] =
    &["backup", "multiphp", "multiphp_ini_editor", "mysql", "phpmyadmin", "postgres", "remotemysql"];
/// Documented: without the filters, and with the whole zone editor.
const EMAIL: &[&str] = &[
    "autoresponders",
    "changemx",
    "defaultaddress",
    "email_disk_usage",
    "emailauth",
    "emaildomainfwd",
    "forwarders",
    "lists",
    "popaccts",
    "spamassassin",
    "spambox",
    "zoneedit",
];
const WEB: &[&str] = &[
    "awstats",
    "backup",
    "bandwidth",
    "lastvisits",
    "multiphp",
    "multiphp_ini_editor",
    "rawlog",
    "redirects",
    "wordpress",
];
/// A user's own business, with any role or none.
const PERSONAL: &[&str] = &["password", "twofactorauth"];

/// The features of a role. For an administrator, `all` says what there is.
pub(crate) fn opened_by<'a>(role: Role, all: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    match role {
        Role::Admin => all.filter(|f| !OWNER_ONLY.contains(f)).collect(),
        Role::Database => DATABASE.to_vec(),
        Role::Email => EMAIL.to_vec(),
        Role::Web => WEB.to_vec(),
    }
}

impl Member {
    pub(crate) fn is(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }

    /// Whether a role opens the feature. Not whether the account has it.
    pub(crate) fn has(&self, feature: &str) -> bool {
        PERSONAL.contains(&feature)
            || self.is(Role::Admin) && !OWNER_ONLY.contains(&feature)
            || self.is(Role::Database) && DATABASE.contains(&feature)
            || self.is(Role::Email) && EMAIL.contains(&feature)
            || self.is(Role::Web) && WEB.contains(&feature)
    }

    /// Whoever installs WordPress or restores files can run programs as the account.
    /// Nobody else gets a way to do that by accident.
    pub(crate) fn may_run_programs(&self) -> bool {
        self.is(Role::Admin) || self.is(Role::Web)
    }
}

pub(super) fn allows(state: &State, caller: &Caller, member: &Member, op: &Op, needed: &[&str]) -> bool {
    if needed.is_empty() {
        return open_without_feature(member, op);
    }
    needed.iter().any(|f| features::opens(state, caller, f)) && !goes_too_far(member, op)
}

/// Parts of an open tool that would give more than the role is for.
fn goes_too_far(member: &Member, op: &Op) -> bool {
    use backup::Op as Backup;
    if member.may_run_programs() {
        return false;
    }
    match op {
        Op::Mail(mail::Op::AddForwarders { to, .. }) => to.iter().any(is_program),
        Op::Mail(mail::Op::SetDefault { to, .. }) => is_program(to),
        // Free text can name a file that PHP runs before every script. The known settings cannot.
        Op::Web(web::Op::WriteSettings { scope: web::Scope::Website { .. }, .. }) => true,
        // The rest of a backup holds every file, mailbox and key of the account.
        Op::Backup(op) => !matches!(
            op,
            Backup::RestorePart { part: backup::Part::Databases, .. }
                | Backup::Download { what: backup::Download::Database(_), .. }
                | Backup::Archives { .. }
                | Backup::Progress { .. }
        ),
        // The whole account in one archive.
        Op::Transfer(_) => true,
        _ => false,
    }
}

fn is_program(to: &mail::Target) -> bool {
    matches!(to, mail::Target::Pipe(_))
}

fn open_without_feature(member: &Member, op: &Op) -> bool {
    let any_role = !member.roles.is_empty();
    match op {
        Op::ServerInfo | Op::Privileges => true,
        Op::Session(op) => {
            use session::Op::*;
            // Their password comes here while the owner has to change the account's.
            matches!(
                op,
                WhoAmI | SignIn | SignOut | HasWebmail | Account { .. } | ListSessions { .. } | ChangePassword { .. }
            )
        }
        Op::Hooks(hooks::Op::Before(_) | hooks::Op::After { .. }) => true,
        Op::Features(feature::Op::OfAccount { .. }) => true,
        // What every page needs: the provider's look and news.
        Op::Accounts(accounts::Op::BrandFor { .. }) => true,
        // Belong to the facts about the account, which every tool reads.
        Op::Accounts(accounts::Op::EnhancementsOf { .. }) | Op::Ssl(ssl::Op::KeyType { .. }) => any_role,
        Op::External(
            External::Buttons { .. } | External::Connect { .. } | External::Own { .. } | External::RemoveOwn { .. },
        ) => true,
        Op::People(People::Me | People::ChangeMe { .. } | People::Roles) => true,
        // Shows only what the roles open.
        Op::Plugins(Plugin::Menu | Plugin::Icon { .. } | Plugin::Page(_)) => true,
        Op::Security(Security::Strength(StrengthOp::Measure(_) | StrengthOp::Read)) => true,
        // `twofactor::whom` reads the account's name as the team user's own.
        Op::Security(Security::TwoFactor(op)) => {
            use TwoFactorOp::*;
            matches!(op, Policy | Issuer | Generate { .. } | Set { .. } | RemoveOwn { .. } | List { user: Some(_) })
        }
        // The addresses are in the facts about the account too. When the owner signed in is theirs to know.
        Op::Personal(
            Personal::Contacts { .. } | Personal::Notices { .. } | Personal::News { .. } | Personal::CacheId { .. },
        ) => any_role,
        // What several tools need, and what tells nothing that a visitor could not learn.
        Op::Domains(domains::Op::List { account: Some(_) })
        | Op::Quota(quota::Op::Status | quota::Op::Usage { .. })
        | Op::Web(web::Op::Versions | web::Op::Websites { account: Some(_) })
        | Op::Server(server::Op::Overview { .. })
        | Op::Dns(dns::Op::NameServers)
        | Op::Resellers(resellers::Op::Owned { .. })
        | Op::Ssl(ssl::Op::Hosts { account: Some(_) }) => any_role,
        // Keeps an open tool alive, and says which server it is.
        Op::Db(db::Op::ToolInUse { .. } | db::Op::Server { account: Some(_) }) => {
            member.is(Role::Database) || member.is(Role::Admin)
        }
        Op::SshPort
        | Op::Ftp(ftp::Op::Server)
        | Op::Security(Security::Shell { set: None, .. } | Security::Waf(WafOp::Installed))
        | Op::Ssl(
            ssl::Op::Generate { .. }
            | ssl::Op::AutoProblems { user: Some(_), .. }
            | ssl::Op::AutoExcluded { .. }
            | ssl::Op::AutoStatus { .. },
        )
        // What a screen remembers, such as the terminal.
        | Op::Files(files::Op { work: Work::Tool(Tool::Values { .. } | Tool::SetValues { .. }), .. }) => {
            member.is(Role::Admin)
        }
        _ => false,
    }
}
