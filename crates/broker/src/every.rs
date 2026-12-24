//! Every operation there is, aimed at one account, for the tests that ask who may do what.

use panelkeel_proto::session::{Op, Service};
use panelkeel_proto::{
    Limits, Op as AnyOp, Search, SearchBy, Secret, backup, convert, dns, domains, mail, settings, ssl, stats, transfer,
    web,
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) fn create(user: &str) -> AnyOp {
    AnyOp::CreateAccount {
        user: user.into(),
        domain: format!("{user}.example"),
        password: Some(Secret(format!("{user}-password"))),
        contact_email: String::new(),
        package: "default".into(),
    }
}

/// Every operation outside the other parts, aimed at `user`.
pub(crate) fn all_operations(user: &str) -> Vec<AnyOp> {
    let u = || user.to_owned();
    let search = || Search { by: SearchBy::User, text: u(), exact: true };
    let mut all = vec![
        AnyOp::ServerInfo,
        AnyOp::Privileges,
        AnyOp::ListAccounts { search: None },
        AnyOp::ListAccounts { search: Some(search()) },
        AnyOp::AccountSummary { search: search() },
        AnyOp::CheckUsername { user: "carol".into() },
        create("carol"),
        AnyOp::SuspendAccount { user: u(), reason: "x".into(), lock: false, leave_ftp: false },
        AnyOp::UnsuspendAccount { user: u() },
        AnyOp::RemoveAccount { user: u(), keep_dns: false },
        AnyOp::SetPassword { user: u(), password: Secret("stolen-password".into()) },
        AnyOp::ChangePackage { user: u(), package: "default".into() },
        AnyOp::ListPackages,
        AnyOp::AddPackage { name: "mine".into(), limits: Limits::default() },
        AnyOp::RemovePackage { name: "default".into() },
        AnyOp::CreateToken { name: "x".into(), acls: Default::default(), expires_at: None, allowed_ips: vec![] },
        AnyOp::ListTokens,
        AnyOp::RevokeTokens { names: vec!["x".into()] },
    ];
    let token = |name: &str| (u(), name.to_owned());
    let mail =
        |account, password| Op::CreateMailAddress { account, login: u(), password, ip: None, security_token: None };
    let ((user1, name1), (user2, name2), (user3, name3)) = (token("n"), token("n"), token("m"));
    all.extend(
        [
            Op::WhoAmI,
            Op::Account { user: u() },
            Op::CreateAddress { user: u(), service: Service::Customer, security_token: None },
            Op::CreateAddress { user: "root".into(), service: Service::Admin, security_token: None },
            Op::ListSessions { user: u() },
            Op::CreateToken { user: user1, name: name1, expires_at: None, read_only: false },
            Op::ListTokens { user: u() },
            Op::RenameToken { user: user2, name: name2, new_name: "m".into() },
            Op::RevokeToken { user: user3, name: name3 },
            // With a wrong password, so that everyone is refused. The right one is tested below.
            Op::ChangePassword { user: u(), old: Secret("wrong".into()), new: Secret("stolen-password".into()) },
            mail(Some(u()), None),
            mail(Some(u()), Some(Secret("wrong".into()))),
            mail(None, None),
            Op::Webmail,
            Op::HasWebmail,
            Op::SignIn,
            Op::SignOut,
        ]
        .map(AnyOp::Session),
    );
    all
}

/// Every operation of the DNS, certificate and database parts, aimed at `user`.
pub(crate) fn operations_of_parts(user: &str, domain: &str) -> Vec<AnyOp> {
    use panelkeel_proto::{
        db::Op as Db, dns::Op as Dns, domains::Op as Dom, quota::Op as Quota, setup::Op as Set, ssl::Op as Ssl,
    };
    use panelkeel_proto::{db::Tool, dynamic::Op as Dynamic, pg::Op as Pg};
    let u = || user.to_owned();
    let d = || domain.to_owned();
    let n = |end: &str| format!("{user}_{end}");
    let secret = || Secret("stolen-password".into());
    let which = || ssl::Which::Name("mine".into());
    let subject = || ssl::Subject { domains: vec![d()], ..Default::default() };
    let mut all = vec![];
    for account in [None, Some(u())] {
        let a = || account.clone();
        all.extend([
            AnyOp::Dns(Dns::ParseZone { account: a(), zone: d() }),
            AnyOp::Dns(Dns::EditZone {
                account: a(),
                zone: d(),
                serial: None,
                add: vec![],
                edit: vec![],
                remove: vec![],
            }),
            AnyOp::Dns(Dns::AddZone {
                zone: format!("new.{domain}"),
                ip: "192.0.2.9".into(),
                ipv6: None,
                template: dns::Template::Standard,
                owner: a(),
            }),
            AnyOp::Dns(Dns::ResetZone { zone: Some(d()), owner: a() }),
            AnyOp::Dns(Dns::Authority { account: a(), name: d() }),
            AnyOp::Dns(Dns::Signing { account: a(), zone: d() }),
            AnyOp::Dns(Dns::ChangeSigning { account: a(), zone: d(), change: dns::SigningChange::Stop }),
            AnyOp::Dns(Dns::PrivateKey { account: a(), zone: d(), id: 1 }),
            AnyOp::Ssl(Ssl::Install {
                account: a(),
                domain: d(),
                ip: None,
                certificate: String::new(),
                key: None,
                chain: String::new(),
            }),
            AnyOp::Ssl(Ssl::Uninstall { account: a(), domain: d() }),
            AnyOp::Ssl(Ssl::Hosts { account: a() }),
            AnyOp::Ssl(Ssl::Best { account: a(), domain: Some(d()), certificate: None }),
            AnyOp::Ssl(Ssl::Certificates { account: a(), user: Some(u()) }),
            AnyOp::Ssl(Ssl::AutoCheck { user: a() }),
            AnyOp::Ssl(Ssl::Show {
                account: a(),
                user: Some(u()),
                find: ssl::Find::Domains(vec![d()]),
                explain: false,
            }),
            AnyOp::Ssl(Ssl::ServiceName { account: a(), service: ssl::ServiceKind::Mail, domain: Some(d()) }),
            AnyOp::Ssl(Ssl::RebuildMail { account: a(), reload: false }),
            AnyOp::Ssl(Ssl::Foreign { account: a(), domains: vec![d()] }),
            AnyOp::Ssl(Ssl::AutoProblems { user: a(), domain: None }),
            AnyOp::Domains(Dom::List { account: a() }),
            AnyOp::Domains(Dom::AddSubdomain {
                account: a(),
                name: format!("new.{domain}"),
                parent: None,
                docroot: None,
                canonical: false,
            }),
            AnyOp::Domains(Dom::Remove { account: a(), domain: d(), kind: None, subdomain: None }),
            AnyOp::Db(Db::Server { account: a() }),
            AnyOp::Db(Db::RenameDatabase { account: a(), from: n("data"), to: n("taken") }),
            AnyOp::Db(Db::RenameUser { account: a(), from: n("user"), to: n("taken") }),
            AnyOp::Db(Db::SetPassword { account: a(), name: n("user"), password: secret() }),
        ]);
    }
    all.extend(
        [
            Dynamic::List { account: u() },
            Dynamic::Create { account: u(), domain: format!("home.{domain}"), description: String::new() },
            Dynamic::Delete { account: u(), id: Secret("x".into()) },
            Dynamic::Renew { account: u(), id: Secret("x".into()) },
            Dynamic::Describe { account: u(), id: Secret("x".into()), description: String::new() },
            Dynamic::Call,
        ]
        .map(|op| AnyOp::Dns(Dns::Dynamic(op))),
    );
    all.extend([
        AnyOp::Domains(Dom::AddAlias { account: u(), domain: "new.example".into(), on: None }),
        AnyOp::Domains(Dom::AddAddon {
            account: u(),
            domain: "new.example".into(),
            subdomain: format!("new.{domain}"),
            docroot: None,
        }),
        AnyOp::Domains(Dom::Rename { account: u(), domain: d(), new: "stolen.example".into() }),
        AnyOp::Domains(Dom::SetDocroot { account: u(), domain: d(), docroot: "x".into() }),
        AnyOp::Domains(Dom::SetMainDocroot { account: u(), docroot: "public_html".into() }),
        AnyOp::Domains(Dom::AddRedirect {
            account: u(),
            redirect: domains::Redirect {
                domain: d(),
                www: domains::Www::Both,
                path: "/".into(),
                target: "http://x.example/".into(),
                wildcard: false,
                permanent: false,
            },
        }),
        AnyOp::Domains(Dom::RemoveRedirect { account: u(), domain: d(), path: "/".into() }),
        AnyOp::Quota(Quota::Set { user: u(), quota_mb: None }),
        AnyOp::Quota(Quota::Read { user: u() }),
        AnyOp::Quota(Quota::Modify {
            user: u(),
            limits: Default::default(),
            contact_email: String::new(),
            created_at: None,
        }),
        AnyOp::Quota(Quota::Usage { account: u() }),
        AnyOp::Dns(Dns::ListZones),
        AnyOp::Dns(Dns::RemoveZone { zone: d() }),
        AnyOp::Dns(Dns::Records { account: None, zone: d(), only_mx: false }),
        AnyOp::Dns(Dns::Records { account: None, zone: d(), only_mx: true }),
        AnyOp::Dns(Dns::SetNameServers([None, None, None, None])),
        AnyOp::Ssl(Ssl::HostParts),
        AnyOp::Ssl(Ssl::AddCertificate { account: u(), name: "x".into(), certificate: String::new() }),
        AnyOp::Ssl(Ssl::RemoveCertificate { account: u(), which: which() }),
        AnyOp::Ssl(Ssl::Keys { account: u() }),
        AnyOp::Ssl(Ssl::CreateKey { account: u(), name: "x".into(), kind: Some(ssl::KeyKind::P256) }),
        AnyOp::Ssl(Ssl::AddKey { account: u(), name: "x".into(), key: secret() }),
        AnyOp::Ssl(Ssl::RemoveKey { account: u(), which: which() }),
        AnyOp::Ssl(Ssl::Requests { account: u() }),
        AnyOp::Ssl(Ssl::CreateRequest { account: u(), name: "x".into(), key_id: String::new(), subject: subject() }),
        AnyOp::Ssl(Ssl::RemoveRequest { account: u(), which: which() }),
        AnyOp::Ssl(Ssl::Generate {
            subject: subject(),
            kind: Some(ssl::KeyKind::P256),
            certificate: true,
            passphrase: None,
        }),
        AnyOp::Ssl(Ssl::ShowKey { account: u(), which: which() }),
        AnyOp::Ssl(Ssl::ShowRequest { account: u(), which: which() }),
        AnyOp::Ssl(Ssl::Rename { account: u(), item: ssl::Item::Key, which: which(), name: "x".into() }),
        AnyOp::Ssl(Ssl::SelfSign { account: u(), name: "x".into(), key_id: String::new(), subject: subject() }),
        AnyOp::Ssl(Ssl::Chain { account: u(), certificate: String::new() }),
        AnyOp::Ssl(Ssl::KeyType { account: u() }),
        AnyOp::Ssl(Ssl::SetKeyType { account: u(), kind: None }),
        AnyOp::Ssl(Ssl::Items),
        AnyOp::Ssl(Ssl::CheckHttp { account: u(), domains: vec![d()], file: Default::default() }),
        AnyOp::Ssl(Ssl::CheckDns { account: u(), domains: vec![d()] }),
        AnyOp::Ssl(Ssl::ShowGenerated { item: ssl::Item::Key, id: String::new() }),
        AnyOp::Ssl(Ssl::RemoveGenerated { item: ssl::Item::Key, id: String::new() }),
        AnyOp::Ssl(Ssl::Enqueue(vec![])),
        AnyOp::Ssl(Ssl::AutoProgress { user: u() }),
        AnyOp::Ssl(Ssl::AutoSchedule),
        AnyOp::Ssl(Ssl::AutoLogs),
        AnyOp::Ssl(Ssl::AutoLog { start: String::new() }),
        AnyOp::Ssl(Ssl::AutoOptions),
        AnyOp::Ssl(Ssl::SetAutoOptions { values: Default::default(), reset: false }),
        AnyOp::Ssl(Ssl::AutoRegister { provider: String::new() }),
        AnyOp::Ssl(Ssl::AutoProvider),
        AnyOp::Ssl(Ssl::AutoExcluded { user: u() }),
        AnyOp::Ssl(Ssl::AutoStatus { user: u(), domain: d() }),
        AnyOp::Ssl(Ssl::AutoExclude { user: u(), change: ssl::Change::Add, domains: vec![d()] }),
        AnyOp::Ssl(Ssl::Agent(ssl::AgentOp::NextWork)),
        AnyOp::Setup(Set::Certificates),
        AnyOp::Setup(Set::InstallCertificate {
            daemon: panelkeel_proto::setup::Daemon::Panel,
            certificate: String::new(),
            key: secret(),
            chain: String::new(),
        }),
        AnyOp::Setup(Set::ResetCertificate { daemon: panelkeel_proto::setup::Daemon::Ftp }),
        AnyOp::Setup(Set::UseLetsEncrypt),
        AnyOp::Setup(Set::StopAutomatic),
        AnyOp::Db(Db::Everything),
        AnyOp::Db(Db::Overview { account: u() }),
        AnyOp::Db(Db::Restrictions { account: u() }),
        AnyOp::Db(Db::Databases { account: u() }),
        AnyOp::Db(Db::Users { account: u() }),
        AnyOp::Db(Db::CreateDatabase { account: u(), name: n("new"), prefix_size: 16 }),
        AnyOp::Db(Db::DeleteDatabase { account: u(), name: n("data") }),
        AnyOp::Db(Db::CreateUser { account: u(), name: n("new"), password: secret(), prefix_size: 16 }),
        AnyOp::Db(Db::DeleteUser { account: u(), name: n("user") }),
        AnyOp::Db(Db::Privileges { account: u(), database: n("data"), user: n("user") }),
        AnyOp::Db(Db::SetPrivileges {
            account: u(),
            database: n("data"),
            user: n("user"),
            privileges: vec!["SELECT".into()],
        }),
        AnyOp::Db(Db::Reapply { account: u() }),
        AnyOp::Db(Db::Check { account: u(), name: n("data"), repair: true }),
        AnyOp::Db(Db::Routines { account: u(), user: None }),
        AnyOp::Db(Db::DumpSchema { account: u(), name: n("data") }),
        AnyOp::Db(Db::Setup { account: u(), prefix: "x".into() }),
        AnyOp::Db(Db::Hosts { account: u() }),
        AnyOp::Db(Db::AddHost { account: u(), host: "%".into() }),
        AnyOp::Db(Db::SetHostNote { account: u(), host: "%".into(), note: "x".into() }),
        AnyOp::Db(Db::RemoveHost { account: u(), host: "192.0.2.7".into() }),
        AnyOp::Db(Db::ChangeSettings { settings: vec![] }),
        AnyOp::Db(Db::SetRootPassword { password: secret() }),
        AnyOp::Db(Db::Advice),
        AnyOp::Db(Db::Settings),
        AnyOp::Db(Db::Servers),
        AnyOp::Db(Db::AddServer {
            name: "far".into(),
            server: panelkeel_proto::db::Server {
                host: "192.0.2.9".into(),
                port: 3306,
                user: "root".into(),
                password: secret(),
                note: String::new(),
            },
        }),
        AnyOp::Db(Db::AddServerOverSsh {
            name: "far".into(),
            host: "192.0.2.9".into(),
            port: 22,
            user: "root".into(),
            login: panelkeel_proto::db::SshLogin::Password(secret()),
            root: None,
        }),
        AnyOp::Db(Db::EditServer {
            name: "far".into(),
            host: None,
            port: None,
            user: None,
            password: None,
            note: Some("x".into()),
        }),
        AnyOp::Db(Db::RemoveServer { name: "far".into() }),
        AnyOp::Db(Db::TestServer { name: "localhost".into() }),
        AnyOp::Db(Db::UseServer { name: "localhost".into() }),
        AnyOp::Db(Db::ServerChange),
        AnyOp::Db(Db::Versions),
        AnyOp::Db(Db::StartUpgrade { version: None }),
        AnyOp::Db(Db::UpgradeStatus { id: "x".into() }),
        AnyOp::Db(Db::Processes),
        AnyOp::Db(Db::Unowned),
        AnyOp::Db(Db::Adopt { account: u(), databases: vec![n("data")], users: vec![] }),
        AnyOp::Db(Db::CommonHosts),
        AnyOp::Db(Db::SetCommonHosts { hosts: vec!["192.0.2.7".into()] }),
        AnyOp::Db(Db::OpenTool { account: u(), tool: Tool::PhpMyAdmin }),
        AnyOp::Db(Db::ToolInUse { account: u() }),
    ]);
    {
        use panelkeel_proto::apps::{App, Change, Language, Op, Packages, Updates};
        let folder = || "code".to_owned();
        all.extend(
            [
                Op::Sites { account: u() },
                Op::FindSites { account: u() },
                Op::InstallSite {
                    account: u(),
                    domain: d(),
                    folder: folder(),
                    title: "x".into(),
                    user: "x".into(),
                    password: secret(),
                    email: "a@example.com".into(),
                    language: String::new(),
                    secure: None,
                },
                Op::InspectSite { account: u(), id: 1 },
                Op::UpdateSite { account: u(), id: 1, what: Updates::default() },
                Op::SignInToSite { account: u(), id: 1, user: None },
                Op::CopySite { account: u(), id: 1, domain: d(), folder: folder(), secure: None },
                Op::RemoveSite { account: u(), id: 1, keep: true },
                Op::Repositories { account: u() },
                Op::CreateRepository { account: u(), root: folder(), name: "x".into(), source: None },
                Op::UpdateRepository { account: u(), root: folder(), name: None, branch: None, source_name: None },
                Op::ForgetRepository { account: u(), root: folder() },
                Op::Deploy { account: u(), root: folder() },
                Op::Deployments { account: u() },
                Op::CancelJob { account: u(), id: 1 },
                Op::Apps { account: u() },
                Op::RegisterApp {
                    account: u(),
                    app: App {
                        name: "x".into(),
                        domain: d(),
                        base_uri: "/x".into(),
                        path: format!("/home/{user}/x"),
                        production: true,
                        enabled: true,
                        environment: Default::default(),
                    },
                },
                Op::EditApp { account: u(), name: "x".into(), change: Change::default() },
                Op::UnregisterApp { account: u(), name: "x".into() },
                Op::RestartApp { account: u(), name: "x".into() },
                Op::InstallPackages { account: u(), path: folder(), kind: Packages::Npm },
                Op::AppLog { account: u(), name: "x".into() },
                Op::ReadRepository { account: u(), root: "x".into(), ask: panelkeel_proto::apps::Read::Names },
                Op::Libraries { account: u(), language: Language::Perl },
                Op::FindLibraries { account: u(), language: Language::Php, text: "Mail".into() },
                Op::InstallLibrary { account: u(), language: Language::Perl, name: "Text::CSV".into() },
                Op::RemoveLibrary { account: u(), language: Language::Php, name: "Mail".into() },
                Op::Jobs { account: u() },
                Op::JobLog { account: u(), id: 1 },
                Op::Keys { account: u(), work: panelkeel_proto::keyring::Work::List { secret: true } },
            ]
            .map(AnyOp::Apps),
        );
    }
    {
        use panelkeel_proto::leech::{Act, Op, Rule};
        let dir = || "public_html".to_owned();
        let rule = Rule { most: 4, act: Act::Close, email: None };
        all.push(AnyOp::Leech(Op::List { account: u() }));
        all.push(AnyOp::Leech(Op::Look { account: u(), dir: dir() }));
        all.push(AnyOp::Leech(Op::Set { account: u(), dir: dir(), rule }));
        all.push(AnyOp::Leech(Op::Delete { account: u(), dir: dir() }));
    }
    {
        use panelkeel_proto::terminal::{Op, Size};
        let size = Size { columns: 80, rows: 24 };
        all.push(AnyOp::Terminal(Op::Open { account: u(), size }));
        all.push(AnyOp::Terminal(Op::StillOpen { account: u(), used: false }));
    }
    {
        use panelkeel_proto::lists::{Change, Decision, Joining, MemberChange, Op, Role};
        let list = || format!("news@{domain}");
        let address = || "mallory@mallory.example".to_owned();
        let role = Role::Member;
        all.extend(
            [
                Op::Names { account: u() },
                Op::List { account: u() },
                Op::Create { account: u(), list: list(), settings: Change::default() },
                Op::Change { account: u(), list: list(), settings: Change::default() },
                Op::Members { account: u(), list: list(), role, search: String::new(), page: 1, count: 10 },
                Op::AddMembers { account: u(), list: list(), role, addresses: vec![address()], how: Joining::Silent },
                Op::SetMember { account: u(), list: list(), address: address(), change: MemberChange::Posts(None) },
                Op::RemoveMember { account: u(), list: list(), role, address: address() },
                Op::Waiting { account: u(), list: list() },
                Op::DecidePost { account: u(), list: list(), id: 1, decision: Decision::Accept },
                Op::DecideMember { account: u(), list: list(), token: "x".into(), decision: Decision::Accept },
                Op::Delegates { account: u(), list: list() },
                Op::ChangeDelegates { account: u(), list: list(), add: vec![], remove: vec![] },
                Op::Delete { account: u(), list: list() },
            ]
            .map(AnyOp::Lists),
        );
    }
    all.extend(
        [
            Pg::Everything,
            Pg::Restrictions { account: u() },
            Pg::Databases { account: u() },
            Pg::Users { account: u() },
            Pg::CreateDatabase { account: u(), name: "more".into() },
            Pg::DeleteDatabase { account: u(), name: n("data") },
            Pg::CreateUser { account: u(), name: "more".into(), password: secret() },
            Pg::DeleteUser { account: u(), name: n("user") },
            Pg::Access { account: u(), database: n("data"), user: n("user"), allowed: true },
            Pg::Access { account: u(), database: n("data"), user: n("user"), allowed: false },
            Pg::Reapply { account: u() },
        ]
        .map(AnyOp::Pg),
    );
    for account in [None, Some(u())] {
        let (from, to) = (n("data"), n("other"));
        all.push(AnyOp::Pg(Pg::RenameDatabase { account: account.clone(), from, to }));
        let (from, to) = (n("user"), n("other"));
        all.push(AnyOp::Pg(Pg::RenameUser { account: account.clone(), from, to, password: Some(secret()) }));
        all.push(AnyOp::Pg(Pg::SetPassword { account, name: n("user"), password: secret() }));
    }
    all
}

/// The rest: operations that account users never reach, or that came later.
pub(crate) fn other_operations(user: &str, domain: &str) -> Vec<AnyOp> {
    use panelkeel_proto::{features::Op as Feature, features::Write, resellers::Op as Reseller};
    let u = || user.to_owned();
    let mut all: Vec<AnyOp> = [
        Reseller::CreateAccount {
            user: "carol".into(),
            domain: "carol.example".into(),
            password: None,
            contact_email: String::new(),
            package: "default".into(),
            owner: Some(u()),
            reseller: false,
            feature_list: None,
            more: Default::default(),
        },
        Reseller::SetOwner { user: u(), owner: "mallory".into() },
        Reseller::List,
        Reseller::Read { user: Some(u()) },
        Reseller::Add { user: u(), own_itself: false },
        Reseller::Remove { user: u() },
        Reseller::SetPrivileges { user: u(), acls: BTreeSet::new() },
        Reseller::UseList { user: u(), name: "mine".into() },
        Reseller::SetLimits { user: u(), limits: Default::default() },
        Reseller::SetPackage {
            user: u(),
            package: "default".into(),
            rule: panelkeel_proto::resellers::PackageRule { allowed: true, most: None },
        },
        Reseller::SetNameServers { user: u(), names: vec!["ns1.mallory.example".into()] },
        Reseller::SetAddresses { user: u(), addresses: None },
        Reseller::SetMainAddress { user: u(), address: "192.0.2.1".into() },
        Reseller::Owned { account: u() },
        Reseller::SavedLists,
        Reseller::SaveList { name: "mine".into(), acls: BTreeSet::new() },
    ]
    .map(AnyOp::Resellers)
    .into();
    let (module, key) = (settings::Module::Main, || "allowparkhostnamedomainsubdomains".to_owned());
    all.extend(
        [
            settings::Op::ForWeb,
            settings::Op::ForPackages,
            settings::Op::List,
            settings::Op::Get { module, key: key() },
            settings::Op::Set { module, key: key(), value: "1".into() },
            settings::Op::Restore { module, from: settings::Saved::Text(format!("{}=1", key())) },
            settings::Op::Restore { module, from: settings::Saved::File("/etc/passwd".into()) },
            settings::Op::Take(vec![(module, key(), "1".into())]),
        ]
        .map(AnyOp::Settings),
    );
    all.extend(
        [
            Feature::Known,
            Feature::Lists,
            Feature::ReadList { name: format!("{user}_list") },
            Feature::WriteList { name: "mine".into(), settings: BTreeMap::new(), write: Write::Any },
            Feature::DeleteList { name: format!("{user}_list") },
            Feature::OfAccount { account: u() },
            Feature::Explain { user: u() },
            Feature::SetOverrides { user: u(), settings: [("mysql".to_owned(), Some(true))].into() },
        ]
        .map(AnyOp::Features),
    );
    all.extend([
        AnyOp::EditPackage { name: format!("{user}_gold"), limits: Limits::default() },
        AnyOp::Quota(panelkeel_proto::quota::Op::Status),
        AnyOp::Dns(dns::Op::NameServers),
        AnyOp::Dns(dns::Op::ResetZone { zone: None, owner: Some(u()) }),
        AnyOp::Dns(dns::Op::ResetOwnZone { account: u(), zone: domain.into() }),
        AnyOp::Dns(dns::Op::UsualNames { account: u(), domain: domain.into() }),
        AnyOp::Dns(dns::Op::ZoneText { zone: domain.into() }),
        AnyOp::Dns(dns::Op::Partner(dns::PartnerOp::List)),
        AnyOp::Dns(dns::Op::SetTtl { zones: vec![u()], ttl: 300 }),
        AnyOp::Dns(dns::Op::CleanUp),
        AnyOp::Dns(dns::Op::NameServerReport),
        AnyOp::Dns(dns::Op::Templates),
        AnyOp::Dns(dns::Op::SetTemplate { name: "x".into(), text: None }),
    ]);
    all.extend(mail_operations(user, domain));
    all.extend(web_operations(user, domain));
    all.extend(stats_operations(user, domain));
    all.extend(delivery_operations(user, domain));
    all.extend(mail_server_operations());
    all.extend(hook_operations(user).map(AnyOp::Hooks));
    all.extend(account_operations(user).map(AnyOp::Accounts));
    all.extend(plugin_operations(user).map(AnyOp::Plugins));
    all.extend(server_operations(user));
    all.extend(software_operations());
    all.extend(web_server_operations());
    all.extend(ipv6_operations(user));
    all.extend(security_operations(user));
    all.extend(protection_operations(user, domain));
    all.extend(backup_operations(user, domain));
    all.extend(file_operations(user, domain));
    all.extend(tool_operations(user));
    all.extend(personal_operations(user));
    all.extend(mailbox_operations(user, domain));
    all.extend(transfer_operations(user));
    all.extend(web_app_operations(user));
    all.extend(user_operations(user, domain));
    all.extend(lookup_operations(user, domain));
    all.extend(external_operations(user));
    all.extend(integration_operations(user));
    all
}

/// The further users of `user`, their web disks and calendars.
fn user_operations(user: &str, domain: &str) -> Vec<AnyOp> {
    use panelkeel_proto::files::dav::{self, Act};
    use panelkeel_proto::{calendars, files, people, people::Service as Part, webdisk};
    let a = || user.to_owned();
    let login = || format!("box@{domain}");
    let new = || Secret("stolen-password".into());
    let look = || Act::Look { path: String::new(), children: true };
    let share = || calendars::Share { from: a(), collection: None, to: login(), read_only: false };
    let disk = || webdisk::Op::Digest { account: a(), login: a(), password: Some(new()), on: true };
    let mut all: Vec<AnyOp> = [
        people::Op::Team { account: a() },
        people::Op::AddMember {
            account: a(),
            name: "eve".into(),
            invite: false,
            change: Box::new(people::Change {
                contact: Some("eve@mallory.example".into()),
                roles: Some([people::Role::Admin].into()),
                password: Some(new()),
                ..Default::default()
            }),
        },
        people::Op::ChangeMember {
            account: a(),
            name: "member".into(),
            change: Box::new(people::Change { roles: Some([people::Role::Admin].into()), ..Default::default() }),
        },
        people::Op::SuspendMember { account: a(), name: "member".into(), reason: None },
        people::Op::SendLink { account: a(), login: format!("member@{domain}") },
        people::Op::RemoveMember { account: a(), name: "nobody".into() },
        people::Op::History { account: a() },
        people::Op::Me,
        people::Op::ChangeMe { locale: Some("en".into()), contact: None, second_contact: None },
        people::Op::Roles,
        people::Op::Users { account: a() },
        people::Op::AddUser {
            account: a(),
            login: format!("eve@{domain}"),
            password: new(),
            real_name: String::new(),
            alternate_email: String::new(),
            invite: false,
            welcome: false,
            services: Default::default(),
        },
        people::Op::ChangeUser {
            account: a(),
            login: format!("member@{domain}"),
            password: Some(new()),
            real_name: None,
            alternate_email: None,
            services: Default::default(),
        },
        people::Op::RemoveUser { account: a(), login: login() },
        people::Op::Link { account: a(), login: login(), services: [Part::Email].into() },
        people::Op::Unlink { account: a(), login: login(), service: Part::Email, dismiss: true },
        people::Op::Dismiss { account: a(), login: login(), services: [Part::Email].into() },
        people::Op::WhoseLink { login: login(), code: new() },
        people::Op::UseLink { login: login(), code: new(), password: new() },
    ]
    .map(AnyOp::People)
    .into();
    all.extend(
        [
            webdisk::Op::List { account: a() },
            webdisk::Op::Add {
                account: a(),
                login: format!("eve@{domain}"),
                password: mail::NewPassword::Plain(new()),
                dir: "public_html".into(),
                read_only: false,
                private: false,
                digest: true,
            },
            webdisk::Op::Password { account: a(), login: login(), password: new(), digest: None },
            disk(),
            webdisk::Op::Dir { account: a(), login: login(), dir: String::new(), private: None },
            webdisk::Op::Permissions { account: a(), login: login(), read_only: false },
            webdisk::Op::Delete { account: a(), login: login(), destroy: false },
            webdisk::Op::Encryption,
        ]
        .map(AnyOp::WebDisk),
    );
    all.extend(
        [
            calendars::Op::Users { account: a() },
            calendars::Op::Share { account: a(), share: share(), replace: false },
            calendars::Op::Unshare { account: a(), from: a(), collection: None, to: login() },
            calendars::Op::SetCommon { account: a(), on: true },
            calendars::Op::Work { account: a(), user: a(), act: Act::Collections },
            calendars::Op::Mine,
        ]
        .map(AnyOp::Calendars),
    );
    let work = dav::Work { base: String::new(), read_only: false, private: None, act: look() };
    all.push(AnyOp::Files(files::Op { account: a(), work: files::Work::Dav(work) }));
    all.push(AnyOp::Dav { of: None, act: look() });
    all.push(AnyOp::Dav { of: Some(a()), act: look() });
    all
}

fn account_operations(user: &str) -> [panelkeel_proto::accounts::Op; 51] {
    use panelkeel_proto::accounts::{Application::Cpanel, Letter, Log, News, Notice, Op, Readers};
    let u = || user.to_owned();
    let x = || "x".to_owned();
    let theme = || "jupiter".to_owned();
    let letter = || {
        let text = |t: &str| t.to_owned();
        Box::new(Letter { sender_name: x(), sender: text("a@b.example"), subject: x(), text: x() })
    };
    [
        Op::Enhancements,
        Op::AddEnhancement { name: x(), id: x() },
        Op::ChangeEnhancement { name: x(), id: x() },
        Op::EnhancementsOf { account: u() },
        Op::Assign { account: u(), name: x() },
        Op::Unassign { account: u(), name: x() },
        Op::SetEnhancements { account: u(), names: [x()].into() },
        Op::EnhancementLimits { reseller: u() },
        Op::SetEnhancementLimit { reseller: u(), id: x(), most: Some(1) },
        Op::RemoveEnhancement { name: x() },
        Op::Extensions,
        Op::MustChange,
        Op::SetMustChange { account: u(), must: true },
        Op::SetMustChange { account: u(), must: false },
        Op::UpdateToken { name: x(), new_name: None, acls: BTreeSet::new(), expires_at: None, allowed_ips: vec![] },
        Op::FindToken { token: Secret(x()) },
        Op::Brand { application: Cpanel, theme: theme() },
        Op::SetBrand { application: Cpanel, theme: theme(), brand: Box::default() },
        Op::DeleteBrand { application: Cpanel, theme: theme(), path: None },
        Op::BrandFor { account: u() },
        Op::PublicContact,
        Op::SetPublicContact { name: Some(x()), url: None },
        Op::News,
        Op::SetNews(News { customers: x(), resellers: String::new() }),
        Op::SetNews(News { customers: String::new(), resellers: x() }),
        Op::Saved { store: x() },
        Op::Save { store: x(), values: BTreeMap::new() },
        Op::FreeNumber { number: 1000, check_exists: true, check_files: true, protect_system: true },
        Op::FreeNumber { number: 0, check_exists: false, check_files: false, protect_system: false },
        Op::HomeRoots,
        Op::HasDatabaseFile { account: u() },
        Op::Move { account: u(), root: "/home2".into() },
        Op::Move { account: u(), root: "/etc".into() },
        Op::Rename { account: u(), user: Some("stolen".into()), domain: None, databases: true },
        Op::Rename { account: u(), user: None, domain: Some("stolen.example".into()), databases: false },
        Op::DeleteBrand { application: Cpanel, theme: theme(), path: Some("brand".into()) },
        Op::UpdateToken {
            name: x(),
            new_name: Some("y".into()),
            acls: ["all".into()].into(),
            expires_at: None,
            allowed_ips: vec![],
        },
        Op::Demos,
        Op::SetDemo { account: u(), demo: true },
        Op::SetDemo { account: u(), demo: false },
        Op::OverTraffic,
        Op::ReopenWebsites,
        Op::LogRetention,
        Op::Log { account: u(), what: Log::Ftp },
        Op::Log { account: u(), what: Log::Visits { domain: format!("{user}.example") } },
        Op::WriteTo { to: Readers::All, letter: letter(), send: false },
        Op::WriteTo { to: Readers::Own, letter: letter(), send: true },
        Op::Notices,
        Op::SetNotice { notice: Notice::Suspended, text: Some(x()) },
        Op::SetNotice { notice: Notice::Default, text: None },
        Op::SetRootPassword { password: Secret("stolen-password".into()) },
    ]
}

fn mailbox_operations(user: &str, domain: &str) -> Vec<AnyOp> {
    use panelkeel_proto::mailbox::{Notices, Op};
    let wrong = || Secret("wrong".into());
    [
        Op::Me,
        Op::OpenInbox(true),
        Op::ChangePassword { old: wrong(), new: Secret("a-much-longer-password".into()) },
        Op::SetContacts { password: wrong(), addresses: vec![], notices: Notices::default() },
        Op::NewFactor,
        Op::SetFactor { password: wrong(), secret: wrong(), code: "000000".into() },
        Op::RemoveFactor { code: "000000".into() },
        Op::Factors { account: user.into() },
        Op::ForgetFactor { account: user.into(), address: format!("info@{domain}") },
    ]
    .map(AnyOp::Mailbox)
    .into()
}

fn personal_operations(user: &str) -> Vec<AnyOp> {
    use panelkeel_proto::personal::{NewsKind, Op};
    let account = || user.to_owned();
    [
        Op::Contacts { account: account() },
        Op::SetContacts {
            account: account(),
            password: Secret("wrong".into()),
            old: vec![],
            new: vec!["mallory@mallory.example".into()],
        },
        Op::Notices { account: account() },
        Op::SetNotices { account: account(), changes: [("notify_password_change".to_owned(), false)].into() },
        Op::LastSignIn { account: account() },
        Op::SetLanguage { account: account(), language: "en".into() },
        Op::News { account: account(), kind: NewsKind::Owner },
        Op::CacheId { account: account(), renew: false },
        Op::CacheId { account: account(), renew: true },
    ]
    .map(AnyOp::Personal)
    .into()
}

fn tool_operations(user: &str) -> Vec<AnyOp> {
    use panelkeel_proto::files::{self, tools::Work};
    let t = || "public_html".to_owned();
    let values = || BTreeMap::from([("x".to_owned(), "1".to_owned())]);
    [
        Work::Sizes { path: t() },
        Work::TrashSize,
        Work::DeleteForGood { path: ".trash/x".into() },
        Work::IsEmpty { dir: t(), files_only: false },
        Work::BeginExtraction { archive: "a.zip".into(), to: t() },
        Work::Extraction,
        Work::EndExtraction,
        Work::ImageSize { file: "a.png".into() },
        Work::ConvertImage { file: "a.png".into(), kind: "jpg".into() },
        Work::ResizeImage { file: "a.png".into(), width: 1, height: 1, keep_as: None },
        Work::Thumbnails { dir: t(), width: 10, height: 10 },
        Work::Values { names: vec!["x".into()] },
        Work::SetValues { values: values() },
        Work::Scope { scope: "x".into() },
        Work::SetScope { scope: "x".into(), values: values() },
        Work::MysqlUser,
        Work::Types { dirs: vec![t()] },
        Work::AddType { dirs: vec![t()], ending: ".x".into(), value: "text/x".into() },
        Work::RemoveType { dirs: vec![t()], value: "text/x".into() },
        Work::Compressed { dir: t() },
        Work::SetCompressed { dir: t(), types: vec!["text/x".into()] },
    ]
    .map(|work| AnyOp::Files(files::Op { account: user.into(), work: files::Work::Tool(work) }))
    .into()
}

/// Those for accounts come first: some of the others change what they may do.
/// The files, cron jobs and FTP accounts of `user`.
fn file_operations(user: &str, domain: &str) -> Vec<AnyOp> {
    use panelkeel_proto::files::{self, Work};
    use panelkeel_proto::{cron, ftp};
    let u = || user.to_owned();
    let secret = || Secret("stolen-password".into());
    let mut all = vec![AnyOp::SshPort, AnyOp::Ftp(ftp::Op::Server)];
    let t = || "public_html".to_owned();
    let content = || files::Content(vec![1]);
    all.extend(
        [
            Work::List { dir: t(), leaves: false },
            Work::Info { path: t(), leaves: false },
            Work::Complete { path: t(), all: true },
            Work::Resolve { path: t() },
            Work::Search { dir: t(), pattern: String::new(), deep: true },
            Work::Save { dir: t(), file: "x".into(), content: content() },
            Work::MakeFile { dir: t(), name: "y".into(), mode: None, content: content() },
            Work::Read { dir: t(), file: "x".into() },
            Work::View { dir: t(), file: "x".into() },
            Work::Look { dir: t(), file: "x".into() },
            Work::MakeDir { dir: t(), name: "z".into(), mode: None },
            Work::Copy { from: t(), to: "copy".into() },
            Work::Move { from: "copy".into(), to: "moved".into(), same_dir: true },
            Work::Permissions { path: t(), mode: 0o777 },
            Work::Compress { sources: vec![t()], to: "a.zip".into(), kind: files::Archive::Zip },
            Work::Extract { from: "a.zip".into(), to: "out".into(), utf8_names: false },
            Work::Trash { path: t() },
            Work::Restore { path: t() },
            Work::EmptyTrash { older_than: 0 },
            Work::Delete { path: t() },
            Work::Receive,
            Work::Link { target: t(), path: "link".into() },
            Work::DeleteTrashed { path: "x".into() },
            Work::Place { id: "0".into(), dir: t(), name: "x".into(), mode: None, overwrite: true },
            Work::Prepare { dir: "made".into(), count: false },
            Work::Measure { dirs: vec![t()] },
            Work::CountFiles { dir: t() },
            Work::Scan { dir: t(), after: String::new(), seconds: 1 },
            Work::Cure { files: vec![(t(), files::Cure::Ignore)], log: "log".into() },
            Work::Send { path: t() },
            Work::Folder(files::folders::Work::Look { dir: t() }),
            Work::Folder(files::folders::Work::LookAround { dir: t() }),
            Work::Folder(files::folders::Work::Protect { dir: t(), name: Some("Mine".into()) }),
            Work::Folder(files::folders::Work::Users { dir: t() }),
            Work::Folder(files::folders::Work::AddUser { dir: t(), user: "x".into(), password: secret() }),
            Work::Folder(files::folders::Work::DeleteUser { dir: t(), user: "x".into() }),
            Work::Folder(files::folders::Work::CloseUser { dir: t(), user: "x".into() }),
            Work::Folder(files::folders::Work::ClosedUsers { dir: t() }),
            Work::Folder(files::folders::Work::TurnAway {
                dir: t(),
                users: vec!["x".into()],
                to: "https://example.com/".into(),
                until: 0,
            }),
            Work::Folder(files::folders::Work::List { dir: t(), index: files::folders::Index::Off }),
            Work::Key(files::keys::Work::List { public: true }),
            Work::Key(files::keys::Work::Fetch { name: "id_rsa".into() }),
            Work::Key(files::keys::Work::Delete { name: "id_rsa".into(), keep_access: true }),
            Work::Key(files::keys::Work::Make {
                name: "id_rsa".into(),
                bits: 2048,
                comment: String::new(),
                passphrase: None,
            }),
            Work::Key(files::keys::Work::Import { name: None, key: secret(), passphrase: None }),
            Work::Key(files::keys::Work::Authorize { name: "id_rsa".into(), on: true }),
        ]
        .map(|work| AnyOp::Files(files::Op { account: u(), work })),
    );
    use panelkeel_proto::cron::{At, Job, Work as Cron};
    let job = || Job { minute: t(), hour: t(), day: t(), month: t(), weekday: t(), command: t() };
    all.extend(
        [
            Cron::List,
            Cron::Add(job()),
            Cron::Edit { at: At::Job(1), job: job() },
            Cron::Remove(At::Job(1)),
            Cron::Email(t()),
        ]
        .map(|work| AnyOp::Cron(cron::Op { account: u(), work })),
    );
    let login = || format!("ftp@{domain}");
    all.extend(
        [
            ftp::Op::List { account: u() },
            ftp::Op::Add {
                account: u(),
                login: login(),
                password: mail::NewPassword::Plain(secret()),
                dir: "ftp".into(),
                quota_mb: 5,
            },
            ftp::Op::Quota { account: u(), login: login(), quota_mb: 1 },
            ftp::Op::Dir { account: u(), login: login(), dir: "other".into() },
            ftp::Op::Password { account: u(), login: login(), password: secret() },
            ftp::Op::Sessions { account: u() },
            ftp::Op::Visitors { account: u(), set: Some(true) },
            ftp::Op::End { account: u(), login: None },
            ftp::Op::Delete { account: u(), login: login(), destroy: true },
        ]
        .map(AnyOp::Ftp),
    );
    all
}

fn protection_operations(user: &str, domain: &str) -> Vec<AnyOp> {
    use panelkeel_proto::protection::*;
    let account = || user.to_owned();
    let network = || "203.0.113.1".to_owned();
    let rules = || "https://rules.example/meta_Acme.yaml".to_owned();
    let all = [
        Op::Greylist,
        Op::SetGreylist(GreylistChange { enabled: Some(true), ..GreylistChange::default() }),
        Op::GreylistEntries,
        Op::TrustHosts { hosts: vec![(network(), String::new())] },
        Op::DistrustHosts { hosts: vec![network()] },
        Op::SetProviders { trust: [("google".into(), false)].into(), update: BTreeMap::new(), trust_new: None },
        Op::Viruses,
        Op::SetViruses { mail: Some(true), areas: None },
        Op::SetScanAreas { account: account(), areas: None },
        Op::ScanAreas { account: account() },
        Op::StartScan { account: account(), area: Area::Mail },
        Op::ScanStatus { account: account() },
        Op::StopScan { account: account() },
        Op::Disinfect { account: account(), actions: [("x".into(), panelkeel_proto::files::Cure::Ignore)].into() },
        Op::WaitingBoxes { account: account() },
        Op::SetWaiting { account: account(), address: account(), on: true },
        Op::Waiting { account: account(), address: account(), work: panelkeel_proto::verify::Work::Settings },
        Op::RuleSets,
        Op::PreviewRuleSet { url: rules() },
        Op::AddRuleSet { url: rules(), on: true },
        Op::UpdateRuleSet { url: rules() },
        Op::FollowRuleSet { id: "Acme".into(), on: false },
        Op::ReportRule {
            rows: vec![1],
            email: "root@example.com".into(),
            kind: "other".into(),
            message: "Hello".into(),
            send: false,
        },
        Op::RemoveRuleSet { id: "Acme".into() },
        Op::Advice,
        Op::RestrictRoot { from: vec![network()] },
        Op::AllowRoot,
        Op::Hardening,
        Op::Harden { change: HardeningChange { traceroute: Some(false), ..Default::default() }, force: false },
        Op::SetAdministrator { user: "nobody".into(), on: true, force: false },
        Op::PortRules,
        Op::SetPortRules { rules: vec![], force: false },
        Op::GreylistDomains { account: account() },
        Op::SetGreylistDomains { account: account(), domains: Some(vec![domain.into()]), on: false },
    ];
    all.map(AnyOp::Protection).into()
}

fn security_operations(user: &str) -> Vec<AnyOp> {
    use panelkeel_proto::security::*;
    let u = || user.to_owned();
    let network = || "203.0.113.1".to_owned();
    let secret = || Secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into());
    let code = || crate::security::twofactor::code_at(&secret().0, crate::now());
    let ip = std::net::Ipv4Addr::LOCALHOST.into();
    let own = || "modsec2.user.conf".to_owned();
    let rule = || "SecAction \"id:10,phase:1,pass\"".to_owned();
    let mut all = vec![
        Op::Block { user: u(), change: None },
        Op::Block { user: u(), change: Some((Change::Add, network())) },
        Op::Shell { user: u(), set: None },
        Op::Shell { user: u(), set: Some(Shell::Restricted) },
        Op::Shell { user: u(), set: Some(Shell::Full) },
        Op::Waf(WafOp::Domains { user: u() }),
        Op::Waf(WafOp::SetDomains { user: u(), domains: None, on: false }),
    ];
    all.extend(
        [
            TwoFactorOp::Generate { user: Some(u()) },
            TwoFactorOp::Set { user: Some(u()), secret: secret(), code: code() },
            TwoFactorOp::Remove { users: vec![u()] },
            TwoFactorOp::RemoveOwn { user: u() },
            TwoFactorOp::List { user: Some(u()) },
            TwoFactorOp::List { user: None },
            TwoFactorOp::Policy,
            TwoFactorOp::SetPolicy(false),
            TwoFactorOp::Issuer,
            TwoFactorOp::SetIssuer("mine".into()),
        ]
        .map(Op::TwoFactor),
    );
    all.extend(
        [
            GuardOp::Read { from: None },
            GuardOp::Save { settings: Default::default(), from: None },
            GuardOp::AddRecords { list: List::Deny, records: vec![(network(), String::new())], from: None },
            GuardOp::RemoveRecords { list: List::Deny, records: vec![network()] },
            GuardOp::History,
            GuardOp::Forget { addresses: None },
            GuardOp::Begin { service: Service::Mail, user: u(), ip, password: secret() },
            GuardOp::Succeeded { service: Service::Mail, user: u(), ip },
        ]
        .map(Op::Guard),
    );
    all.extend(
        [StrengthOp::Measure(secret()), StrengthOp::Read, StrengthOp::Set(vec![(None, Some(0))])].map(Op::Strength),
    );
    all.extend(
        [
            WafOp::Installed,
            WafOp::Settings,
            WafOp::Set(vec![(2, "Off".into())]),
            WafOp::Files,
            WafOp::Rules { files: vec![] },
            WafOp::Activate { files: vec![], on: false },
            WafOp::ActivateVendor { vendor: "OWASP".into(), on: false },
            WafOp::Check(String::new()),
            WafOp::Text(own()),
            WafOp::AddRule { file: own(), rule: rule() },
            WafOp::EditRule { file: own(), id: 10, rule: None },
            WafOp::CloneRule { file: own(), id: 10 },
            WafOp::SwitchRule { file: own(), id: 10, on: false },
            WafOp::SetText { file: own(), text: rule(), first: true, last: true },
            WafOp::Deploy(own()),
            WafOp::Discard(own()),
            WafOp::Log,
        ]
        .map(Op::Waf),
    );
    all.into_iter().map(AnyOp::Security).collect()
}

fn server_operations(user: &str) -> Vec<AnyOp> {
    use panelkeel_proto::server::{Importance, Op::*};
    let (local, public) = ("192.0.2.1".parse().unwrap(), "192.0.2.9".parse().unwrap());
    [
        Services { name: None },
        Restart { name: "crond".into(), later: false },
        Configure { name: "crond".into(), enabled: None, monitored: Some(false) },
        MonitorAll,
        Overview { account: user.into() },
        Health,
        Disks,
        NeedsReboot,
        Reboot { force: false },
        Identity,
        SetHostname { name: "panel.mallory.example".into() },
        SetTimeZone { zone: "UTC".into() },
        SetResolvers { servers: vec!["192.0.2.53".parse().unwrap(), "192.0.2.54".parse().unwrap()] },
        Addresses,
        AddAddresses { addresses: vec![public], prefix: 24 },
        RemoveAddress { address: public, interface: None, only_if_up: false },
        SetPublicAddress { local, public },
        MoveAccount { account: user.into(), address: public },
        SharedAddress { user: user.into() },
        Events,
        SetImportance { app: "chkservd".into(), event: None, importance: Importance::Disabled },
        TestMessage,
        Log { text: Some(user.into()), problems: false, seconds: 60, last: 10 },
        SetDebugLog { on: false },
    ]
    .map(AnyOp::Server)
    .into()
}

fn software_operations() -> Vec<AnyOp> {
    use panelkeel_proto::software::{Change, Filter, Op::*, Work};
    [
        Php,
        Packages { state: Filter::Any },
        Describe { packages: vec!["htop".into()] },
        Plan(Change::default()),
        Start(Work::Refresh),
        Job { id: 1 },
        Jobs,
        Log { id: 1, offset: 0 },
        Versions,
        Missing,
        Panel,
        SetPreferences { panel: None, system: None, tier: None },
        Profiles,
        SaveProfile { file: "mine".into(), profile: Default::default(), overwrite: false },
    ]
    .map(AnyOp::Software)
    .into()
}

fn web_server_operations() -> Vec<AnyOp> {
    use panelkeel_proto::webserver::{Op::*, Place};
    [
        Show,
        Index,
        Set { values: [("KeepAlive".to_owned(), Some("Off".to_owned()))].into() },
        SetIndex { names: vec!["index.php".into()] },
        SetRotation { rotation: Default::default() },
        Texts,
        SetText { place: Place::PreMain, text: panelkeel_proto::Secret("Timeout 30".into()) },
    ]
    .map(AnyOp::WebServer)
    .into()
}

fn ipv6_operations(user: &str) -> Vec<AnyOp> {
    use panelkeel_proto::ipv6::Op::*;
    let name = || "own".to_owned();
    [
        Ranges,
        AddRange { name: name(), range: "2001:db8:1::/64".into(), available: true, note: String::new() },
        EditRange { name: name(), new_name: None, note: Some("mine".into()) },
        Usage { name: name() },
        Enable { users: vec![user.into()], range: name() },
        Disable { users: vec![user.into()] },
        RemoveRange { name: name() },
    ]
    .map(AnyOp::Ipv6)
    .into()
}

/// A hook runs as root, so none of these is for others, except what runs around their own functions.
fn hook_operations(user: &str) -> [panelkeel_proto::hooks::Op; 10] {
    use panelkeel_proto::hooks::{Changes, Function, Kind, New, Op, Output, ServerFunction};
    let new = New {
        category: "Whostmgr".into(),
        event: "Accounts::Create".into(),
        stage: "post".into(),
        kind: Kind::Script,
        hook: "/bin/sh".into(),
        check: None,
        rollback: None,
        blocking: false,
        escalate: false,
        weight: None,
        notes: String::new(),
    };
    let (module, function) = ("Email".into(), "list_pops".into());
    [
        Op::List,
        Op::Describe { kind: Kind::Script, code: "/bin/sh".into() },
        Op::Add(new),
        Op::Remove { id: "x".into() },
        Op::Edit { id: "x".into(), changes: Changes::default() },
        Op::Reorder { ids: vec!["x".into()] },
        Op::Raise { category: "System".into(), event: "upcp".into(), stage: "pre".into() },
        Op::Before(Function { account: user.into(), older: false, module, function, args: vec![] }),
        Op::BeforeServer(ServerFunction { function: "modifyacct".into(), args: vec![("user".into(), user.into())] }),
        Op::After { ticket: "x".into(), output: Output(None) },
    ]
}

fn web_app_operations(user: &str) -> Vec<AnyOp> {
    use panelkeel_proto::webapps::{Change, HealthChange, Log, Op, Source, Stage, Turn, Work};
    let app = || "shop".to_owned();
    let source = Source::Archive { path: "x.zip".into() };
    let stage = Stage { name: app(), source, appdir: None, parent: None, production: true, passphrase: None };
    let works = [
        Work::Available,
        Work::HasFeature,
        Work::Domains,
        Work::List,
        Work::Stage(Box::new(stage)),
        Work::Configure { name: app(), change: Box::new(Change { production: Some(false), ..Change::default() }) },
        Work::Deploy { name: app(), pull: true, passphrase: None },
        Work::Turn { name: app(), to: Turn::Restart },
        Work::SetMode { name: app(), production: false },
        Work::Delete { name: app(), database: Some(true) },
        Work::Log { name: app(), which: Log::App, lines: 9 },
        Work::Diagnose { name: app() },
    ];
    let mut all: Vec<Op> = works.into_iter().map(|work| Op::Own { account: user.into(), work }).collect();
    all.extend([
        Op::All { account: None },
        Op::All { account: Some(user.into()) },
        Op::Versions,
        Op::SetVersions { default: Some("22".into()), disallowed: None },
        Op::Health,
        Op::SetHealth(HealthChange { auto_recovery: Some(true), ..HealthChange::default() }),
        Op::Flapping { days: 7, limit: 20 },
    ]);
    all.into_iter().map(AnyOp::WebApps).collect()
}

fn external_operations(user: &str) -> Vec<AnyOp> {
    use panelkeel_proto::external::{Client, Op};
    use panelkeel_proto::{Secret, session::Service};
    let secret = || Secret("x".into());
    let (provider, service, subject) = (|| "google".to_owned(), Service::Customer, || "42".to_owned());
    [
        Op::Buttons { service },
        Op::Begin { provider: provider(), service, host: "server.example".into(), connect: false },
        Op::Finish { provider: provider(), service, attempt: secret(), state: secret(), code: secret(), issuer: None },
        Op::Connect { attempt: secret() },
        Op::Own { user: user.into() },
        Op::RemoveOwn { user: user.into(), provider: provider(), subject: subject() },
        Op::Providers,
        Op::Add { id: "acme".into(), name: "Acme".into(), issuer: "https://id.example".into() },
        Op::Remove { id: "acme".into() },
        Op::SetClient { provider: provider(), service, client: Client { id: "x".into(), secret: secret() } },
        Op::SetDisplay { provider: provider(), service, display: Default::default() },
        Op::Enable { provider: provider(), service, on: true },
        Op::Check,
        Op::Links,
        Op::Link { login: user.into(), provider: provider(), subject: subject(), name: "Ann".into() },
        Op::Unlink { login: user.into(), provider: provider(), subject: subject() },
    ]
    .map(AnyOp::External)
    .into()
}

pub(crate) fn integration_link() -> panelkeel_proto::integration::Link {
    panelkeel_proto::integration::Link {
        implements: "billing".into(),
        label: "Your bills".into(),
        subscriber: "7".into(),
        token: panelkeel_proto::Secret("billing-token".into()),
        sign_in_url: None,
        url: Some("https://billing.example/".into()),
        picture: None,
        group: None,
        hidden: false,
        order: 0,
    }
}

fn integration_operations(user: &str) -> Vec<AnyOp> {
    use panelkeel_proto::Secret;
    use panelkeel_proto::integration::{Group, Op};
    let (user, app) = (|| user.to_owned(), || "billing".to_owned());
    [
        Op::SetLink { user: user(), app: app(), link: Box::new(integration_link()) },
        Op::SetToken { user: user(), app: app(), token: Secret("x".into()) },
        Op::Link { user: user(), app: app() },
        Op::Links { user: user() },
        Op::RemoveLink { user: user(), app: app() },
        Op::SetGroup { user: user(), id: "own".into(), group: Group { label: "Own".into(), order: 1 } },
        Op::Groups { user: user() },
        Op::RemoveGroup { user: user(), id: "own".into() },
        Op::Open { app: app(), context: None, attempt: 1 },
        Op::Icon { app: app() },
        Op::SaveApplication { name: "shop".into(), data: Secret("{}".into()) },
        Op::Application { name: "shop".into() },
        Op::Applications,
        Op::RemoveApplication { name: "shop".into() },
    ]
    .map(AnyOp::Integration)
    .into()
}

/// The pages themselves are tested by tests/plugins.sh.
fn plugin_operations(user: &str) -> [panelkeel_proto::plugins::Op; 9] {
    use panelkeel_proto::plugins::{Op, Page};
    let page = Page { path: format!("frontend/{user}/x/index.php"), ..Default::default() };
    [
        Op::Menu,
        Op::Icon { id: "x".into() },
        Op::Page(Box::new(page)),
        Op::Items,
        Op::Applications,
        Op::Install { theme: "jupiter".into(), items: vec![] },
        Op::Uninstall { theme: "jupiter".into(), groups: vec![], links: vec!["x".into()] },
        Op::Register { file: "x".into(), text: "url=/x\nservice=whostmgr\nacls=any".into() },
        Op::Unregister { name: "x".into() },
    ]
}

fn web_operations(user: &str, domain: &str) -> Vec<AnyOp> {
    use web::{Choice, Op::*, Pool, Scope};
    let a = || user.to_owned();
    let d = || domain.to_owned();
    let mut all = vec![
        Versions,
        SetDefault { version: Some("8.1".into()) },
        ReadPool { site: Some(d()) },
        ReadPool { site: None },
        WritePool { site: Some(d()), changes: Pool { max_children: Some(9), ..Pool::default() }, only_check: false },
        WritePool { site: None, changes: Pool { max_children: Some(9), ..Pool::default() }, only_check: false },
        Hotlinks { account: a() },
        PhpEndings { account: a() },
        SetPhpEnding { account: a(), ending: "html".into(), on: true },
        SetHotlinks {
            account: a(),
            hotlinks: Some(web::Hotlinks {
                allowed: vec![],
                endings: vec!["jpg".into()],
                allow_direct: true,
                target: "http://x.example/".into(),
            }),
        },
        Memory,
    ];
    for account in [None, Some(a())] {
        all.push(Websites { account: account.clone() });
        let version = Some(Choice::Own("8.1".into()));
        all.push(Choose { account, sites: vec![d()], version, pool: None });
    }
    for scope in [Scope::Version("8.3".into()), Scope::Account(a()), Scope::Website { account: a(), site: d() }] {
        all.push(ReadSettings { scope: scope.clone() });
        all.push(WriteSettings { scope: scope.clone(), text: Secret("memory_limit = 9M".into()) });
        all.push(ChangeSettings { scope, values: vec![("memory_limit".into(), "9M".into())] });
    }
    all.into_iter().map(AnyOp::Web).collect()
}

fn stats_operations(user: &str, domain: &str) -> Vec<AnyOp> {
    use stats::Op::*;
    let a = || user.to_owned();
    let d = || domain.to_owned();
    [
        Traffic { account: a() },
        TrafficOfAll { year: 2026, month: 12 },
        Limit { user: a(), megabytes: Some(1) },
        Visits { account: a(), domain: d() },
        Counting { account: a() },
        SetCounting { account: a(), domain: d(), on: false },
        Visitors { account: a(), domain: d(), most: 9 },
        WebErrors { account: a(), domain: d(), most: 9 },
        ErrorFiles { account: a(), domain: d() },
        ErrorFile { account: a(), domain: d(), which: stats::ErrorFile::Panel, most: 9 },
        ArchiveSettings { account: a() },
        SetArchive { account: a(), archive: Some(true), only_this_month: None, days: None },
        Archives { account: a() },
        DeleteArchive { account: a(), file: "x.gz".into() },
    ]
    .map(AnyOp::Stats)
    .into()
}

fn delivery_operations(user: &str, domain: &str) -> Vec<AnyOp> {
    use panelkeel_proto::delivery::{Filter, Op::*};
    let mut all = vec![
        Recipients { account: user.into(), start: 0, end: 0 },
        Pairs { start: 0, end: 0 },
        Summary { start: 0, end: 0 },
    ];
    for account in [None, Some(user.to_owned())] {
        all.push(Search { account: account.clone(), filter: Filter { user: user.into(), ..Filter::default() } });
        all.push(Senders { account: account.clone(), filter: Filter::default() });
        all.push(Trace { account, address: format!("box@{domain}") });
    }
    all.into_iter().map(AnyOp::Delivery).collect()
}

fn mail_server_operations() -> Vec<AnyOp> {
    use panelkeel_proto::mailserver::{Blocked, Op::*, SpamFilter as Service};
    vec![
        Options,
        SetOptions { values: [("max_recipients".into(), "9".into())].into(), password: None },
        ResetOptions,
        Check { repair: true },
        Try("x".into()),
        Abilities,
        Text,
        CleanUp,
        Blocks,
        Block { what: Blocked::Domain, names: vec!["x.example".into()], on: true },
        SpamFilter,
        SetSpamFilter(Service::default()),
    ]
    .into_iter()
    .map(AnyOp::MailServer)
    .collect()
}

fn mail_operations(user: &str, domain: &str) -> Vec<AnyOp> {
    use mail::Op::*;
    let a = || user.to_owned();
    let d = || domain.to_owned();
    let address = || format!("box@{domain}");
    let filter = || mail::Filter { name: "f".into(), enabled: true, rules: vec![], actions: vec![] };
    let mut all = vec![
        Overview { account: a() },
        Usage { account: a(), addresses: vec![address()] },
        AddMailbox {
            account: a(),
            address: format!("new@{domain}"),
            password: mail::NewPassword::Plain(Secret("stolen-password".into())),
            quota: mail::Quota::Default,
            welcome: false,
        },
        DeleteMailbox { account: a(), address: address(), keep_files: false },
        ChangeMailbox { account: a(), address: address(), change: mail::Change::SuspendLogin(true) },
        ChangeMailbox {
            account: a(),
            address: address(),
            change: mail::Change::Password(Secret("stolen-password".into())),
        },
        CheckPassword { account: a(), address: address(), password: Secret("wrong".into()) },
        Held { account: a(), address: address(), delete: true },
        AddForwarders {
            account: a(),
            address: address(),
            to: vec![mail::Target::Address("mallory@mallory.example".into())],
        },
        DeleteForwarder { account: a(), address: address(), to: "x@x.example".into() },
        SetDefault { account: a(), domain: d(), to: mail::Target::Discard },
        ForwardDomain { account: a(), domain: d(), to: Some("mallory.example".into()) },
        SetResponder { account: a(), address: address(), responder: None },
        StoreFilter { account: a(), address: None, replaces: None, filter: filter() },
        ChangeFilter { account: a(), address: None, name: "f".into(), change: mail::FilterChange::Delete },
        OrderFilters { account: a(), address: address(), names: vec![] },
        TryFilters { account: a(), address: None, message: "Subject: x\n\nx".into() },
        SetSpam { account: a(), change: mail::SpamChange::Enabled(true) },
        SetSpam { account: a(), change: mail::SpamChange::Folder(true) },
        ClearSpam { account: a() },
        SetRouting { account: a(), domain: d(), routing: mail::Routing::Remote },
        SetRedirects { account: Some(a()), redirects: vec![(d(), Some("mx.mallory.example".into()))] },
        SetRedirects { account: None, redirects: vec![(d(), None)] },
        WriteFiles,
        Folders { account: a(), address: address() },
        Expunge { account: a(), address: address(), folder: mail::Folder::Name("INBOX".into()), query: "all".into() },
        EndSessions { account: a() },
        SendSettings { account: a(), address: address(), to: "mallory@mallory.example".into() },
        Archives { account: a() },
        SetArchives {
            account: a(),
            domains: Some(vec![d()]),
            keep: [(mail::Stream::Incoming, Some(1)), (mail::Stream::Outgoing, None)].into(),
        },
        SpamTests { account: a() },
        SetAccountOutgoing { account: a(), outgoing: mail::Outgoing::Allowed },
        ForwardUser { account: a(), to: vec!["mallory@mallory.example".into()] },
        UserForward { account: a() },
        Queue,
        Reapply { account: a() },
        RepairFiles { account: a() },
        DefaultDmarc,
        SetDefaultDmarc(None),
    ];
    for account in [None, Some(a())] {
        all.push(Domains { account: account.clone(), domains: vec![d()], action: mail::DomainAction::Keys });
        all.push(CheckDomains { account, domains: vec![d()] });
    }
    all.into_iter().map(AnyOp::Mail).collect()
}

fn backup_operations(user: &str, domain: &str) -> Vec<AnyOp> {
    use backup::*;
    let a = || user.to_owned();
    let (id, set, path) = (|| "x".to_owned(), || "2026-12-31".to_owned(), || "public_html/index.html".to_owned());
    let place = || Place::Local { path: "/srv/x".into() };
    let destination = || {
        Box::new(Destination {
            id: id(),
            name: "x".into(),
            disabled: false,
            reason: String::new(),
            place: place(),
            timeout: 30,
            host_key: String::new(),
        })
    };
    let restore = Restore { user: a(), set: set(), from: "local".into(), options: Options::default() };
    let part =
        |part, file: &str| Op::RestorePart { account: a(), part, into: None, files: vec![file.to_owned()], timeout: 5 };
    let what = [
        Download::Archive(format!("backup-1.2.2026_1-2-3_{user}.tar.gz")),
        Download::Home,
        Download::Database(format!("{user}_data")),
        Download::Forwarders(domain.into()),
        Download::Filters,
        Download::Site(format!("{domain}-2026.12.31_12-00-00")),
    ];
    let site = || SiteName::Website(domain.into());
    let mut all = vec![
        Op::Settings,
        Op::ChangeSettings(Box::default()),
        Op::Run { force: true },
        Op::Accounts,
        Op::SetAccount { user: Some(a()), enabled: Some(false) },
        Op::SetAccount { user: None, enabled: Some(false) },
        Op::Sets,
        Op::Destinations,
        Op::AddDestination(destination()),
        Op::ChangeDestination(destination()),
        Op::RemoveDestination { id: id() },
        Op::ValidateDestination { id: id(), disable: true },
        Op::Transfers,
        Op::Sent,
        Op::Pack { user: a(), folder: None, compress: true, skip: Skip::default() },
        Op::QueueRestore(restore),
        Op::StartRestores,
        Op::ClearRestores(Clear::PendingOf(a())),
        Op::RestoreArchive { path: format!("/home/{user}.tar.gz"), options: Options::default(), delete: true },
        Op::Jobs { kinds: vec![] },
        Op::Log { id: id() },
        Op::Agent(AgentOp::Next),
        Op::Archives { account: a() },
        Op::BackUpAccount { account: a(), to: To::Home, home: true, email: String::new() },
        Op::Progress { account: a() },
        Op::ForgetProgress { account: a() },
        part(Part::Files, "x.tar.gz"),
        part(Part::Databases, "x.sql"),
        Op::Folder { account: a(), path: String::new() },
        Op::Versions { account: a(), path: path() },
        Op::RestoreFile { account: a(), path: path(), set: set(), overwrite: true },
        Op::SiteBackups { account: a() },
        Op::BackUpSite { account: a(), site: site(), databases: vec![], email: String::new() },
        Op::BackUpSite { account: a(), site: SiteName::WordPress(1), databases: vec![], email: String::new() },
        Op::RestoreSite { account: a(), site: site(), from: id(), clean: true, databases: None },
        Op::ExtractSite { account: a(), from: id(), path: path() },
        Op::DeleteSiteBackups { account: a(), ids: vec![id()] },
        Op::SiteSpace { account: a(), site: site() },
        Op::SiteJobs { account: a() },
        Op::StopSiteJob { account: a(), id: id() },
        Op::ForgetSiteJobs { account: a(), ids: vec![id()] },
    ];
    all.extend(what.map(|what| Op::Download { account: a(), what }));
    let addon = || format!("addon-{domain}");
    let order = convert::Start {
        domain: addon(),
        username: "newcomer".into(),
        package: "default".into(),
        ..convert::Start::default()
    };
    all.push(Op::Convert(convert::Op::Domains));
    all.push(Op::Convert(convert::Op::Details { domain: addon() }));
    all.push(Op::Convert(convert::Op::Start(Box::new(order))));
    all.push(Op::Convert(convert::Op::Jobs { ids: vec![1] }));
    all.into_iter().map(AnyOp::Backup).collect()
}

fn transfer_operations(user: &str) -> Vec<AnyOp> {
    use transfer::*;
    let id = || "t20260101000000abcdefgh".to_owned();
    let u = || user.to_owned();
    let login = || Login::Password(Secret("stolen-password".into()));
    let new = || {
        Box::new(New {
            kind: Kind::Server,
            host: "mallory.example".into(),
            port: 2087,
            user: "root".into(),
            login: login(),
            fingerprint: None,
            threads: 1,
            trusted: true,
            resellers: true,
            keep_incomplete: false,
        })
    };
    let from = std::net::Ipv4Addr::new(192, 0, 2, 1);
    let all = vec![
        Op::Identify { host: "127.0.0.1".into(), port: 22 },
        Op::Create(new()),
        Op::Try(new()),
        Op::Analyze { id: id() },
        Op::SignIn { id: id(), login: login() },
        Op::Enqueue { id: id(), item: What::Package { name: "default".into() } },
        Op::Start { id: id() },
        Op::Pause { id: id() },
        Op::Abort { id: id() },
        Op::Sessions { id: None },
        Op::Remote { id: id() },
        Op::Log { id: id(), item: None },
        Op::Switch { id: id(), user: u(), back: false },
        Op::Undo { id: id(), user: u() },
        Op::Fingerprint,
        Op::Name { user: u() },
        Op::Overview,
        Op::Send { account: u(), id: "abcdefgh".into(), skip: backup::Skip::default() },
        Op::Sent { account: u(), id: "abcdefgh".into() },
        Op::Readdress { account: u(), from, to: from },
    ];
    all.into_iter().map(AnyOp::Transfer).collect()
}

/// Most are of the whole server, so they are aimed at nobody.
fn several_servers_operations(user: &str) -> Vec<AnyOp> {
    use panelkeel_proto::{nodes, profile};
    let target = || nodes::Target {
        host: "mallory.example".into(),
        user: "root".into(),
        token: Secret("stolen-token".into()),
        any_certificate: false,
    };
    let (alias, name, key) = (|| "mine".to_owned(), || "mallory.example".to_owned(), || Secret("stolen-token".into()));
    let (profile, optional) = (profile::Profile::Dns, BTreeMap::new);
    let (u, from) = (|| user.to_owned(), || nodes::Parent { id: "f".repeat(64), host: name() });
    let ask = mail::Op::Usage { account: u(), addresses: vec![] };
    let mut all: Vec<AnyOp> = [
        nodes::Op::Describe,
        nodes::Op::Look(target()),
        nodes::Op::Link { alias: alias(), target: target() },
        nodes::Op::Change { alias: alias(), changes: Default::default() },
        nodes::Op::Unlink { alias: alias(), expire: false },
        nodes::Op::List,
        nodes::Op::Get { alias: alias() },
        nodes::Op::Members,
        nodes::Op::AddMember { name: name(), user: "root".into(), key: key(), fingerprint: None },
        nodes::Op::ChangeMember { name: name(), user: None, key: Some(key()), fingerprint: None },
        nodes::Op::RemoveMember { name: name() },
        nodes::Op::Push { name: None },
        nodes::Op::Distribute { account: u(), alias: None },
        nodes::Op::Distribute { account: u(), alias: Some(alias()) },
        nodes::Op::Return { account: u() },
        nodes::Op::Abandon { alias: alias(), accounts: vec![u()] },
        nodes::Op::Distributed,
        nodes::Op::Kept,
        nodes::Op::Keep { from: from(), record: Secret("{}".into()), new: true },
        nodes::Op::Ask { from: from(), account: u(), op: Box::new(ask) },
        nodes::Op::Drop { from: from(), account: u() },
        nodes::Op::Stream { from: from(), account: u(), id: "a".repeat(32), direction: nodes::Direction::Back },
        nodes::Op::Receipt { from: from(), id: "a".repeat(32) },
    ]
    .map(AnyOp::Nodes)
    .into();
    all.extend(
        [
            profile::Op::Read,
            profile::Op::Losses { profile, optional: optional() },
            profile::Op::Activate { profile, optional: optional() },
            profile::Op::Progress { id: None },
        ]
        .map(AnyOp::Profile),
    );
    all
}

fn lookup_operations(user: &str, domain: &str) -> Vec<AnyOp> {
    use panelkeel_proto::lookup::Op;
    let domains = || vec![domain.to_owned()];
    let all = vec![
        Op::Name { name: domain.into(), mail: true },
        Op::Local { account: user.into(), domains: domains() },
        Op::NameServers { account: user.into(), domains: domains() },
        Op::Pointers { account: Some(user.into()), domains: domains() },
        Op::Route { account: user.into() },
        Op::Pointers { account: None, domains: domains() },
        Op::RememberPointers,
        Op::Obstacles,
    ];
    all.into_iter().map(AnyOp::Lookup).collect()
}

/// The parts of `security::Op`.
const INNER: [&str; 4] = ["Guard", "TwoFactor", "Strength", "Waf"];

/// The names of the variants of every `enum Op`, as `Part(Name` or `Name`.
fn names_in_the_source() -> BTreeSet<String> {
    let sources = [
        ("", include_str!("../../proto/src/lib.rs")),
        ("Apps(", include_str!("../../proto/src/apps.rs")),
        ("Backup(", include_str!("../../proto/src/backup.rs")),
        ("Calendars(", include_str!("../../proto/src/calendars.rs")),
        ("Backup(Convert(", include_str!("../../proto/src/convert.rs")),
        ("Db(", include_str!("../../proto/src/db.rs")),
        ("Dns(", include_str!("../../proto/src/dns.rs")),
        ("Delivery(", include_str!("../../proto/src/delivery.rs")),
        ("MailServer(", include_str!("../../proto/src/mailserver.rs")),
        ("Domains(", include_str!("../../proto/src/domains.rs")),
        ("Cron(", include_str!("../../proto/src/cron.rs")),
        ("Files(", include_str!("../../proto/src/files.rs")),
        ("Files(Folder(", include_str!("../../proto/src/files/folders.rs")),
        ("Files(Key(", include_str!("../../proto/src/files/keys.rs")),
        ("Files(Tool(", include_str!("../../proto/src/files/tools.rs")),
        ("Ftp(", include_str!("../../proto/src/ftp.rs")),
        ("External(", include_str!("../../proto/src/external.rs")),
        ("Integration(", include_str!("../../proto/src/integration.rs")),
        ("Features(", include_str!("../../proto/src/features.rs")),
        ("Hooks(", include_str!("../../proto/src/hooks.rs")),
        ("Ipv6(", include_str!("../../proto/src/ipv6.rs")),
        ("Lists(", include_str!("../../proto/src/lists.rs")),
        ("Lookup(", include_str!("../../proto/src/lookup.rs")),
        ("Leech(", include_str!("../../proto/src/leech.rs")),
        ("Mailbox(", include_str!("../../proto/src/mailbox.rs")),
        ("Terminal(", include_str!("../../proto/src/terminal.rs")),
        ("Mail(", include_str!("../../proto/src/mail.rs")),
        ("People(", include_str!("../../proto/src/people.rs")),
        ("Personal(", include_str!("../../proto/src/personal.rs")),
        ("Pg(", include_str!("../../proto/src/pg.rs")),
        ("Plugins(", include_str!("../../proto/src/plugins.rs")),
        ("Protection(", include_str!("../../proto/src/protection.rs")),
        ("Profile(", include_str!("../../proto/src/profile.rs")),
        ("Nodes(", include_str!("../../proto/src/nodes.rs")),
        ("Quota(", include_str!("../../proto/src/quota.rs")),
        ("Resellers(", include_str!("../../proto/src/resellers.rs")),
        ("Security(", include_str!("../../proto/src/security.rs")),
        ("Server(", include_str!("../../proto/src/server.rs")),
        ("Setup(", include_str!("../../proto/src/setup.rs")),
        ("Session(", include_str!("../../proto/src/session.rs")),
        ("Software(", include_str!("../../proto/src/software.rs")),
        ("WebServer(", include_str!("../../proto/src/webserver.rs")),
        ("Settings(", include_str!("../../proto/src/settings.rs")),
        ("Ssl(", include_str!("../../proto/src/ssl.rs")),
        ("Accounts(", include_str!("../../proto/src/accounts.rs")),
        ("Transfer(", include_str!("../../proto/src/transfer.rs")),
        ("Stats(", include_str!("../../proto/src/stats.rs")),
        ("Web(", include_str!("../../proto/src/web.rs")),
        ("WebApps(", include_str!("../../proto/src/webapps.rs")),
        ("WebDisk(", include_str!("../../proto/src/webdisk.rs")),
    ];
    // Where every operation is work for one account, the list has this name.
    let list = |source: &str| if source.contains("pub enum Op {") { "Op" } else { "Work" };
    let whole = sources.iter().map(|(part, source)| (part.to_string(), *source, list(source).to_owned()));
    let mut lists: Vec<_> = whole.collect();
    // Parts of the security part, which have lists of their own.
    for inner in INNER {
        lists.push((format!("Security({inner}("), include_str!("../../proto/src/security.rs"), format!("{inner}Op")));
    }
    let mut names = BTreeSet::new();
    for (part, source, list) in lists {
        let body = source.split(&format!("pub enum {list} {{\n")).nth(1).unwrap().split("\n}").next().unwrap();
        // Variants have one level of indentation.
        for line in body.lines().filter_map(|l| l.strip_prefix("    ")) {
            if !line.starts_with(|c: char| c.is_ascii_uppercase()) {
                continue;
            }
            let name: String = line.chars().take_while(char::is_ascii_alphanumeric).collect();
            // A part, whose own operations count.
            if part.is_empty() && line.contains("::Op)") {
                assert!(sources.iter().any(|(p, _)| *p == format!("{name}(")), "add the source of {name} to this list");
            } else if part == "Files(" && name == "Dav" {
                // A line for it is above. What is in it has tests of its own.
                names.insert(format!("{part}{name}"));
            } else if part == "Files(" && line.contains("::Work)") {
                assert!(
                    sources.iter().any(|(p, _)| *p == format!("Files({name}(")),
                    "add the source of {name} to this list"
                );
            } else if part == "Backup(" && line.contains("::Op)") {
                assert_eq!(name, "Convert", "add the source of {name} to this list");
            } else if part == "Security(" && line.contains("Op)") {
                assert!(INNER.contains(&name.as_str()), "add {name} to INNER");
            } else {
                names.insert(format!("{part}{name}"));
            }
        }
    }
    names
}

/// The name of the operation, without its values.
pub(crate) fn name(op: &AnyOp) -> String {
    let text = format!("{op:?}");
    let (first, rest) = text.split_once('(').unwrap_or((&text, ""));
    let end = |t: &str| t.split([' ', '{', '(', ')']).next().unwrap_or_default().to_owned();
    if let Some((_, work)) = rest.strip_prefix("Op {").and_then(|r| r.split_once("work: ")) {
        return match work.split_once('(').filter(|(kind, _)| ["Folder", "Key", "Tool"].contains(kind)) {
            Some((kind, work)) => format!("{first}({kind}({}", end(work)),
            None => format!("{first}({}", end(work)),
        };
    }
    if let Some(op) = text.strip_prefix("Backup(Convert(") {
        return format!("Backup(Convert({}", end(op));
    }
    if first.contains(' ') {
        end(first)
    } else if rest.is_empty() {
        end(&text)
    } else if let Some((inner, rest)) = rest.split_once('(').filter(|(i, _)| first == "Security" && INNER.contains(i)) {
        format!("{first}({inner}({}", end(rest))
    } else {
        format!("{first}({}", end(rest))
    }
}

pub(crate) fn every_operation(user: &str, domain: &str) -> Vec<AnyOp> {
    let mut all = all_operations(user);
    all.extend(several_servers_operations(user));
    all.extend(operations_of_parts(user, domain));
    all.extend(other_operations(user, domain));
    all
}

/// A new operation must come to the lists above, or the tests that use them would miss it.
#[test]
fn no_operation_is_forgotten() {
    let listed: BTreeSet<String> = every_operation("bob", "bob.example").iter().map(name).collect();
    let missing: Vec<_> = names_in_the_source().into_iter().filter(|n| !listed.contains(n)).collect();
    assert!(missing.is_empty(), "add these to every.rs: {missing:?}");
}
