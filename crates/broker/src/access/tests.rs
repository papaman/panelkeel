//! Resellers against each other, for every operation there is.

use super::*;
use crate::every::{every_operation, name};
use crate::session::Fake;
use crate::{ACLS, FakeSystem, Panel, store::Store};
use panelkeel_proto::{Auth, Limits, Outcome, Reply, Request, Secret};

const HERE: &str = "192.0.2.10";

type Test = Panel<FakeSystem>;

fn root(p: &Test, op: Op) -> Reply {
    p.handle(Request { auth: Auth::LocalRoot, op }, true).unwrap()
}

fn ask(p: &Test, auth: Auth, op: Op) -> Outcome {
    p.handle(Request { auth, op }, false)
}

fn account(user: &str, owner: &str) -> Op {
    Op::Resellers(Reseller::CreateAccount {
        user: user.into(),
        domain: format!("{user}.example"),
        password: Some(Secret(format!("{user}-password"))),
        contact_email: String::new(),
        package: "default".into(),
        owner: Some(owner.into()),
        reseller: false,
        feature_list: None,
        more: Default::default(),
    })
}

fn every_privilege() -> BTreeSet<String> {
    ACLS.iter().filter(|a| !["all", resellers::ACL].contains(a)).map(|a| (*a).to_owned()).collect()
}

fn give(p: &Test, user: &str, acls: BTreeSet<String>) {
    root(p, Op::Resellers(Reseller::SetPrivileges { user: user.into(), acls }));
}

/// Two resellers, and accounts with something to steal. "mallory" attacks,
/// with every privilege except "all".
fn panel() -> (Test, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    let session = Fake { root_password: Some("root-password".into()) };
    let p = Panel::new(store, FakeSystem { session, ..Default::default() });
    for reseller in ["mallory", "rita"] {
        root(&p, account(reseller, "root"));
        root(&p, Op::Resellers(Reseller::Add { user: reseller.into(), own_itself: false }));
        give(&p, reseller, every_privilege());
    }
    for (user, owner) in [("mine", "mallory"), ("nina", "mallory"), ("bob", "rita"), ("dora", "root")] {
        root(&p, account(user, owner));
    }
    // Owned by mallory, but a reseller itself.
    root(&p, Op::Resellers(Reseller::Add { user: "nina".into(), own_itself: false }));
    for user in ["mine", "nina", "rita", "bob", "dora"] {
        let limits = Limits { feature_list: "default".into(), ..Default::default() };
        root(&p, Op::AddPackage { name: format!("{user}_gold"), limits });
        root(&p, list(&format!("{user}_list"), &[]));
        let (name, password) = (format!("{user}_user"), Secret("a-long-password".into()));
        root(
            &p,
            Op::Db(db::Op::CreateDatabase { account: user.into(), name: format!("{user}_data"), prefix_size: 16 }),
        );
        root(&p, Op::Db(db::Op::CreateUser { account: user.into(), name, password, prefix_size: 16 }));
        root(
            &p,
            Op::Mail(mail::Op::AddMailbox {
                account: user.into(),
                address: format!("box@{user}.example"),
                password: mail::NewPassword::Plain(Secret("a-long-password".into())),
                quota: mail::Quota::Default,
                welcome: false,
            }),
        );
    }
    (p, dir)
}

fn list(name: &str, on: &[&str]) -> Op {
    let settings = on.iter().map(|f| ((*f).to_owned(), true)).collect();
    Op::Features(Feature::WriteList { name: name.into(), settings, write: panelkeel_proto::features::Write::Any })
}

/// Signs in to server management.
fn enter(p: &Test, user: &str) -> impl Fn() -> Auth + use<> {
    let password = Auth::Password {
        user: user.into(),
        password: format!("{user}-password"),
        service: Service::Admin,
        ip: HERE.parse().unwrap(),
    };
    let answer = ask(p, password, Op::Session(session::Op::SignIn));
    let Ok(Reply::Session(session::Reply::Session { id, security_token, .. })) = answer else { panic!("{answer:?}") };
    move || Auth::Session {
        id: id.0.clone(),
        security_token: security_token.0.clone(),
        service: Service::Admin,
        ip: HERE.parse().unwrap(),
    }
}

fn state(p: &Test) -> String {
    serde_json::to_string(&p.lock().store.state).unwrap()
}

/// The two end the session that the tests use.
fn is_sign_in_or_out(op: &Op) -> bool {
    matches!(op, Op::Session(session::Op::SignIn | session::Op::SignOut))
}

/// These work for a reseller whatever name is in them, because they are about
/// the caller, or about a new name that the caller may choose.
const ABOUT_THE_CALLER: &[&str] = &[
    "Settings(ForPackages",
    "Settings(ForWeb",
    "Backup(Convert(Domains",
    "ServerInfo",
    "WebDisk(Encryption",
    "WebServer(Index",
    "Session(HasWebmail",
    "Privileges",
    "ListAccounts",
    "CheckUsername",
    "CreateAccount",
    "ListPackages",
    "AddPackage",
    "CreateToken",
    "ListTokens",
    "RevokeTokens",
    "Session(WhoAmI",
    "Dns(ListZones",
    "Dns(NameServers",
    "Domains(List",
    "Ssl(Hosts",
    "Ssl(HostParts",
    "Ssl(Certificates",
    "Ssl(Generate",
    "Ssl(Show",
    "Ssl(ServiceName",
    "Ssl(RebuildMail",
    "Ssl(Foreign",
    "Quota(Status",
    "SshPort",
    "Ftp(Server",
    "Hooks(BeforeServer",
    "People(Me",
    "People(Roles",
    "Features(Known",
    "Features(Lists",
    "Features(WriteList",
    // A page answers by itself that there is none.
    "Plugins(Menu",
    "Plugins(Page",
    "Web(Versions",
    "Stats(TrafficOfAll",
    "Delivery(Search",
    "Delivery(Senders",
    "Delivery(Pairs",
    "Delivery(Trace",
    // The server, for those with "status" and "restart".
    "Accounts(Enhancements",
    "Accounts(Extensions",
    "Accounts(MustChange",
    "Accounts(Demos",
    "Accounts(OverTraffic",
    "Accounts(ReopenWebsites",
    "Accounts(LogRetention",
    "Accounts(Notices",
    "Accounts(SetNotice",
    "Accounts(FindToken",
    "Accounts(UpdateToken",
    "Accounts(Brand",
    "Accounts(SetBrand",
    "Accounts(DeleteBrand",
    "Accounts(PublicContact",
    "Accounts(SetPublicContact",
    "Accounts(News",
    "Accounts(SetNews",
    "Accounts(Saved",
    "Accounts(Save",
    "Server(Services",
    "Server(Disks",
    "Server(NeedsReboot",
    "Server(Restart",
    "Security(TwoFactor(Policy",
    "Security(TwoFactor(Issuer",
    "Security(TwoFactor(List",
    "Security(TwoFactor(Remove",
    "Security(Strength(Measure",
    "Security(Strength(Read",
    "Security(Waf(Installed",
    // On the sign-in page, for everybody.
    "External(Buttons",
    // Of the own customers.
    "External(Links",
    // Each has their own.
    "Integration(Applications",
    "Integration(SaveApplication",
];

#[test]
fn a_reseller_reaches_no_foreign_account_and_does_not_learn_that_it_exists() {
    std::thread::scope(|all| {
        for victim in ["bob", "dora", "rita", "nina"] {
            all.spawn(move || attack(victim));
        }
    });
}

fn attack(victim: &str) {
    let (p, _dir) = panel();
    let mallory = enter(&p, "mallory");
    let saved = p.lock().store.state.clone();
    let before = state(&p);
    let real = every_operation(victim, &format!("{victim}.example"));
    let ghost = every_operation("ghost", "ghost.example");
    for (op, twin) in real.into_iter().zip(ghost).filter(|(op, _)| !is_sign_in_or_out(op)) {
        let (name, text) = (name(&op), format!("{op:?}"));
        // A new zone below somebody's domain is refused, and a zone that nobody has can be made.
        let new_zone = matches!(&op, Op::Dns(dns::Op::AddZone { owner: None, .. }));
        // Repeats the names it was asked for, with keys that are new each time.
        let random = matches!(&op, Op::Ssl(ssl::Op::Generate { .. }));
        // Answers for each name that it was given.
        let repeats = random
            || matches!(&op, Op::Ssl(ssl::Op::Foreign { .. }))
            || matches!(&op, Op::Security(Security::TwoFactor(TwoFactorOp::Remove { .. })));
        let answer = ask(&p, mallory(), op);
        match &answer {
            Err(_) => assert_eq!(state(&p), before, "{text} was refused but changed something"),
            Ok(reply) => {
                assert!(ABOUT_THE_CALLER.contains(&name.as_str()), "{text} worked: {reply:?}");
                // "nina" is the attacker's customer, so its name is no secret.
                assert!(
                    victim == "nina" || repeats || !format!("{reply:?}").contains(victim),
                    "{text} tells {reply:?}"
                );
                let now = &p.lock().store.state;
                assert_eq!(
                    serde_json::to_string(&now.accounts[victim]).unwrap(),
                    serde_json::to_string(&saved.accounts[victim]).unwrap(),
                    "{text}"
                );
            }
        }
        p.lock().store.state = saved.clone();
        let twin = ask(&p, mallory(), twin);
        p.lock().store.state = saved.clone();
        if !new_zone && !random && text.contains(victim) {
            let hide = |o: &Outcome, name: &str| format!("{o:?}").replace(name, "NAME");
            assert_eq!(hide(&answer, victim), hide(&twin, "ghost"), "{text} tells {victim} from nobody");
        }
    }
}

/// Which operations are refused on the reseller's own customer, and with which words.
fn refused(p: &Test, auth: &dyn Fn() -> Auth, user: &str) -> Vec<(String, Failure)> {
    let saved = p.lock().store.state.clone();
    let mut out = vec![];
    for op in every_operation(user, &format!("{user}.example")).into_iter().filter(|op| !is_sign_in_or_out(op)) {
        let name = name(&op);
        if let Err(e) = ask(p, auth(), op) {
            out.push((name, e));
        }
        p.lock().store.state = saved.clone();
    }
    out
}

#[test]
fn a_reseller_reaches_its_customers() {
    let (p, _dir) = panel();
    let mallory = enter(&p, "mallory");
    let refused = refused(&p, &mallory, "mine");
    for (name, e) in &refused {
        assert!(!matches!(e, Failure::Rejected(m) if m.contains("account does not exist")), "{name}: {e:?}");
    }
    // What only an administrator may do, whoever has the account.
    let server: BTreeSet<&str> = refused
        .iter()
        .filter(|(_, e)| match e {
            Failure::MissingPrivilege(acl) if acl == "all" => true,
            Failure::MissingPrivilege(acl) => panic!("the reseller has “{acl}”"),
            _ => false,
        })
        .map(|(n, _)| n.as_str())
        .collect();
    let expected = [
        "Accounts(AddEnhancement",
        "Accounts(ChangeEnhancement",
        "Accounts(EnhancementLimits",
        "Accounts(FreeNumber",
        "Accounts(HomeRoots",
        "Accounts(RemoveEnhancement",
        "Accounts(SetEnhancementLimit",
        "Accounts(SetNews",
        "Accounts(SetRootPassword",
        "Accounts(UpdateToken",
        "Accounts(WriteTo",
        "Backup(Accounts",
        "Backup(AddDestination",
        "Backup(Agent",
        "Backup(ChangeDestination",
        "Backup(ChangeSettings",
        "Backup(ClearRestores",
        "Backup(Destinations",
        "Backup(Jobs",
        "Backup(Log",
        "Backup(Pack",
        "Backup(QueueRestore",
        "Backup(RemoveDestination",
        "Backup(RestoreArchive",
        "Backup(Run",
        "Backup(Sent",
        "Backup(SetAccount",
        "Backup(Sets",
        "Backup(Settings",
        "Backup(StartRestores",
        "Backup(Transfers",
        "Backup(ValidateDestination",
        "Db(AddServer",
        "Db(AddServerOverSsh",
        "Db(Adopt",
        "Db(Advice",
        "Db(ChangeSettings",
        "Db(CommonHosts",
        "Db(EditServer",
        "Db(Everything",
        "Db(Processes",
        "Db(RemoveServer",
        "Db(RenameDatabase",
        "Db(RenameUser",
        "Db(Server",
        "Db(ServerChange",
        "Db(Servers",
        "Db(SetCommonHosts",
        "Db(SetPassword",
        "Db(SetRootPassword",
        "Db(Settings",
        "Db(StartUpgrade",
        "Db(TestServer",
        "Db(Unowned",
        "Db(UpgradeStatus",
        "Db(UseServer",
        "Db(Versions",
        "Delivery(Summary",
        "Dns(CleanUp",
        "Dns(NameServerReport",
        "Dns(Partner",
        "Dns(PrivateKey",
        "Dns(SetTtl",
        "Dns(SetTemplate",
        "Dns(Templates",
        "External(Add",
        "External(Check",
        "External(Enable",
        "External(Providers",
        "External(Remove",
        "External(SetClient",
        "External(SetDisplay",
        "Dns(SetNameServers",
        "Hooks(Add",
        "Hooks(Describe",
        "Hooks(Edit",
        "Hooks(List",
        "Hooks(Raise",
        "Hooks(Remove",
        "Hooks(Reorder",
        "Ipv6(AddRange",
        "Ipv6(Disable",
        "Ipv6(EditRange",
        "Ipv6(Enable",
        "Ipv6(Ranges",
        "Ipv6(RemoveRange",
        "Ipv6(Usage",
        "Lookup(Obstacles",
        "Lookup(Pointers",
        "Lookup(RememberPointers",
        "Mail(CheckDomains",
        "Mail(DefaultDmarc",
        "Mail(Domains",
        "Mail(ForwardUser",
        "Mail(Queue",
        "Mail(Reapply",
        "Mail(RepairFiles",
        "Mail(SetDefaultDmarc",
        "Mail(SetRedirects",
        "Mail(UserForward",
        "Mail(WriteFiles",
        "Nodes(Abandon",
        "Nodes(AddMember",
        "Nodes(Ask",
        "Nodes(Change",
        "Nodes(ChangeMember",
        "Nodes(Describe",
        // To a server that the caller names. Without a name, it follows the reseller.
        "Nodes(Distribute",
        "Nodes(Distributed",
        "Nodes(Drop",
        "Nodes(Get",
        "Nodes(Keep",
        "Nodes(Kept",
        "Nodes(Link",
        "Nodes(List",
        "Nodes(Look",
        "Nodes(Members",
        "Nodes(Push",
        "Nodes(Receipt",
        "Nodes(RemoveMember",
        "Nodes(Return",
        "Nodes(Stream",
        "Nodes(Unlink",
        "Pg(Everything",
        "Pg(RenameDatabase",
        "Pg(RenameUser",
        "Pg(SetPassword",
        "Plugins(Applications",
        "Plugins(Install",
        "Plugins(Items",
        "Plugins(Register",
        "Plugins(Uninstall",
        "Plugins(Unregister",
        "Profile(Activate",
        "Profile(Losses",
        "Profile(Progress",
        "Profile(Read",
        "Protection(AddRuleSet",
        "Protection(Advice",
        "Protection(AllowRoot",
        "Protection(DistrustHosts",
        "Protection(FollowRuleSet",
        "Protection(Greylist",
        "Protection(GreylistEntries",
        "Protection(Harden",
        "Protection(Hardening",
        "Protection(PortRules",
        "Protection(PreviewRuleSet",
        "Protection(RemoveRuleSet",
        "Protection(ReportRule",
        "Protection(RestrictRoot",
        "Protection(RuleSets",
        "Protection(SetAdministrator",
        "Protection(SetGreylist",
        "Protection(SetPortRules",
        "Protection(SetProviders",
        "Protection(SetScanAreas",
        "Protection(SetViruses",
        "Protection(TrustHosts",
        "Protection(UpdateRuleSet",
        "Protection(Viruses",
        "Resellers(Add",
        "Resellers(CreateAccount",
        "Resellers(List",
        "Resellers(Read",
        "Resellers(Remove",
        "Resellers(SaveList",
        "Resellers(SavedLists",
        "Resellers(SetAddresses",
        "Resellers(SetLimits",
        "Resellers(SetMainAddress",
        "Resellers(SetNameServers",
        "Resellers(SetOwner",
        "Resellers(SetPackage",
        "Resellers(SetPrivileges",
        "Resellers(UseList",
        "Security(Guard(AddRecords",
        "Security(Guard(Begin",
        "Security(Guard(Forget",
        "Security(Guard(History",
        "Security(Guard(Read",
        "Security(Guard(RemoveRecords",
        "Security(Guard(Save",
        "Security(Guard(Succeeded",
        "Security(Shell",
        "Security(Strength(Set",
        "Security(TwoFactor(SetIssuer",
        "Security(TwoFactor(SetPolicy",
        "Security(Waf(Activate",
        "Security(Waf(ActivateVendor",
        "Security(Waf(AddRule",
        "Security(Waf(Check",
        "Security(Waf(CloneRule",
        "Security(Waf(Deploy",
        "Security(Waf(Discard",
        "Security(Waf(EditRule",
        "Security(Waf(Files",
        "Security(Waf(Log",
        "Security(Waf(Rules",
        "Security(Waf(Set",
        "Security(Waf(SetText",
        "Security(Waf(Settings",
        "Security(Waf(SwitchRule",
        "Security(Waf(Text",
        "Server(AddAddresses",
        "Server(Addresses",
        "Server(Configure",
        "Server(Events",
        "Server(Health",
        "Server(Identity",
        "Server(Log",
        "Server(MonitorAll",
        "Server(MoveAccount",
        "Server(Reboot",
        "Server(RemoveAddress",
        "Server(SetDebugLog",
        "Server(SetHostname",
        "Server(SetImportance",
        "Server(SetPublicAddress",
        "Server(SetResolvers",
        "Server(SetTimeZone",
        "Server(SharedAddress",
        "Server(TestMessage",
        "Setup(Certificates",
        "Setup(InstallCertificate",
        "Setup(ResetCertificate",
        "Setup(StopAutomatic",
        "Setup(UseLetsEncrypt",
        "Software(Describe",
        "Software(Job",
        "Software(Jobs",
        "Software(Log",
        "Software(Missing",
        "Software(Packages",
        "Software(Panel",
        "Software(Php",
        "Software(Plan",
        "Software(Profiles",
        "Software(SaveProfile",
        "Software(SetPreferences",
        "Software(Start",
        "Software(Versions",
        "WebServer(Set",
        "WebServer(SetIndex",
        "WebServer(SetRotation",
        "WebServer(SetText",
        "WebServer(Show",
        "WebServer(Texts",
        "Session(CreateAddress",
        "MailServer(Abilities",
        "MailServer(Block",
        "MailServer(Blocks",
        "MailServer(Check",
        "MailServer(CleanUp",
        "MailServer(Options",
        "MailServer(ResetOptions",
        "MailServer(SetOptions",
        "MailServer(SetSpamFilter",
        "MailServer(SpamFilter",
        "MailServer(Text",
        "MailServer(Try",
        "Settings(Get",
        "Settings(List",
        "Settings(Restore",
        "Settings(Set",
        "Settings(Take",
        "Ssl(Agent",
        "Ssl(AutoCheck",
        "Ssl(AutoLog",
        "Ssl(AutoLogs",
        "Ssl(AutoOptions",
        "Ssl(AutoProblems",
        "Ssl(AutoProvider",
        "Ssl(AutoRegister",
        "Ssl(AutoSchedule",
        "Ssl(Enqueue",
        "Ssl(Items",
        "Ssl(RemoveGenerated",
        "Ssl(SetAutoOptions",
        "Ssl(ShowGenerated",
        "Transfer(Abort",
        "Transfer(Analyze",
        "Transfer(Create",
        "Transfer(Enqueue",
        "Transfer(Fingerprint",
        "Transfer(Identify",
        "Transfer(Log",
        "Transfer(Name",
        "Transfer(Overview",
        "Transfer(Pause",
        "Transfer(Readdress",
        "Transfer(Remote",
        "Transfer(Sessions",
        "Transfer(SignIn",
        "Transfer(Start",
        "Transfer(Switch",
        "Transfer(Try",
        "Transfer(Undo",
        "Web(ChangeSettings",
        "Web(Choose",
        "Web(Memory",
        "Web(ReadPool",
        "Web(ReadSettings",
        "Web(SetDefault",
        "Web(Websites",
        "Web(WritePool",
        "Web(WriteSettings",
        "WebApps(All",
        "WebApps(Flapping",
        "WebApps(Health",
        "WebApps(SetHealth",
        "WebApps(SetVersions",
        "WebApps(Versions",
    ];
    assert_eq!(server, expected.into());
}

/// Open to every administrator and reseller.
const HARMLESS: &[&str] = &[
    "Accounts(News",
    "Accounts(PublicContact",
    "Accounts(Save",
    "Accounts(Saved",
    "External(Buttons",
    "Features(Known",
    "Ftp(Server",
    "Hooks(BeforeServer",
    "People(Me",
    "People(Roles",
    "Plugins(Menu",
    "Plugins(Page",
    "Privileges",
    "Quota(Status",
    "Security(Strength(Measure",
    "Security(Strength(Read",
    "Security(TwoFactor(Issuer",
    "Security(TwoFactor(Policy",
    "Security(Waf(Installed",
    "ServerInfo",
    "Session(HasWebmail",
    "Session(SignIn",
    "Session(SignOut",
    "Session(WhoAmI",
    "Settings(ForWeb",
    "SshPort",
    "Web(Versions",
    "WebDisk(Encryption",
    "WebServer(Index",
];

/// The token of a program that sells reseller accounts.
fn seller(p: &Test, more: &[&str]) -> impl Fn() -> Auth + use<> {
    let acls = ["create-user-session", "passwd", "kill-acct", "suspend-acct", "upgrade-account"];
    let acls = acls.iter().chain(more).map(|a| (*a).to_owned()).collect();
    let op = Op::CreateToken { name: format!("seller{}", more.len()), acls, expires_at: None, allowed_ips: vec![] };
    let Reply::Token { token, .. } = root(p, op) else { panic!() };
    move || Auth::Token { user: "root".into(), token: token.0.clone(), ip: HERE.parse().unwrap() }
}

fn admin_address(user: &str) -> Op {
    Op::Session(session::Op::CreateAddress { user: user.into(), service: Service::Admin, security_token: None })
}

#[test]
fn a_token_can_sell_reseller_accounts_without_becoming_root() {
    let (p, _dir) = panel();
    let save = |name: &str, acls: &[&str]| {
        let acls = acls.iter().map(|a| (*a).to_owned()).collect();
        root(&p, Op::Resellers(Reseller::SaveList { name: name.into(), acls }));
    };
    save("sold", &["create-acct", "list-accts"]);
    save("everything", &["all"]);
    let add = |own_itself| Op::Resellers(Reseller::Add { user: "dora".into(), own_itself });
    let list = |user: &str, name: &str| Op::Resellers(Reseller::UseList { user: user.into(), name: name.into() });
    let all = || Failure::MissingPrivilege("all".into());
    let acls_of = |user: &str| -> Vec<String> {
        let state = &p.lock().store.state;
        resellers::privileges(state).find(|(u, _)| *u == user).unwrap().1.iter().cloned().collect()
    };

    // Without the privilege, nothing about resellers.
    let weak = seller(&p, &[]);
    for op in [add(false), list("rita", "sold"), admin_address("rita"), Op::Resellers(Reseller::List)] {
        let text = format!("{op:?}");
        assert_eq!(ask(&p, weak(), op).unwrap_err(), Failure::MissingPrivilege(resellers::ACL.into()), "{text}");
    }

    let auth = seller(&p, &[resellers::ACL]);
    assert_eq!(ask(&p, auth(), add(true)).unwrap_err(), all());
    ask(&p, auth(), add(false)).unwrap();
    let limits = panelkeel_proto::resellers::Limits { accounts: Some(3), ..Default::default() };
    ask(&p, auth(), Op::Resellers(Reseller::SetLimits { user: "dora".into(), limits })).unwrap();
    ask(&p, auth(), list("dora", "sold")).unwrap();
    assert!(reason(ask(&p, auth(), list("dora", "missing"))).contains("no list"));
    assert_eq!(acls_of("dora"), ["create-acct", "list-accts"]);
    ask(&p, auth(), admin_address("dora")).unwrap();
    // Not one that is no reseller, and not root.
    assert!(reason(ask(&p, auth(), admin_address("bob"))).contains("Only root and resellers"));
    assert_eq!(ask(&p, auth(), admin_address("root")).unwrap_err(), all());

    // It chooses among the saved lists, but neither writes them nor uses one that makes a second root.
    let own = |user: &str| {
        let acls = ["create-acct".to_owned()].into();
        Op::Resellers(Reseller::SetPrivileges { user: user.into(), acls })
    };
    let write = Op::Resellers(Reseller::SaveList { name: "sold".into(), acls: ["all".to_owned()].into() });
    let owner = Op::Resellers(Reseller::SetOwner { user: "bob".into(), owner: "dora".into() });
    for op in
        [list("dora", "everything"), own("dora"), write, owner, Op::Resellers(Reseller::Remove { user: "dora".into() })]
    {
        let text = format!("{op:?}");
        assert_eq!(ask(&p, auth(), op).unwrap_err(), all(), "{text}");
    }
    assert_eq!(acls_of("dora"), ["create-acct", "list-accts"]);

    // The privilege is for tokens of administrators.
    let give = |op| p.handle(Request { auth: Auth::LocalRoot, op: Op::Resellers(op) }, true);
    let acls: BTreeSet<String> = [resellers::ACL.to_owned()].into();
    assert!(give(Reseller::SetPrivileges { user: "dora".into(), acls: acls.clone() }).is_err());
    assert!(give(Reseller::SaveList { name: "x".into(), acls }).is_err());
}

/// A new password, a session, a contact address or a cron job of such an account would be as good as root's.
#[test]
fn a_weak_token_of_root_gets_nothing_of_a_reseller_with_all_privileges() {
    let (p, _dir) = panel();
    give(&p, "rita", ["all".to_owned()].into());
    let acls = ACLS.iter().filter(|a| **a != "all").map(|a| (*a).to_owned()).collect();
    let op = |name: &str, acls| Op::CreateToken { name: name.into(), acls, expires_at: None, allowed_ips: vec![] };
    let Reply::Token { token, .. } = root(&p, op("strong", acls)) else { panic!() };
    let auth = || Auth::Token { user: "root".into(), token: token.0.clone(), ip: HERE.parse().unwrap() };
    let before = state(&p);
    for work in every_operation("rita", "rita.example") {
        let name = name(&work);
        let about =
            matches!(rule(&p.lock(), &work).who, Who::Use("rita") | Who::Manage("rita") | Who::Resellers(Some("rita")))
                || matches!(&rule(&p.lock(), &work).who, Who::Has(Some(o), _) if o == "rita");
        if about {
            assert_eq!(ask(&p, auth(), work).unwrap_err(), Failure::MissingPrivilege("all".into()), "{name}");
        }
    }
    assert_eq!(state(&p), before);
    let password = |user: &str| Op::SetPassword { user: user.into(), password: Secret("new-password".into()) };
    assert_eq!(ask(&p, auth(), password("rita")).unwrap_err(), Failure::MissingPrivilege("all".into()));
    // Others are as before, and so is root itself.
    ask(&p, auth(), password("mallory")).unwrap();
    root(&p, password("rita"));
}

#[test]
fn without_privileges_a_reseller_can_do_nothing() {
    let (p, _dir) = panel();
    give(&p, "mallory", BTreeSet::new());
    let mallory = enter(&p, "mallory");
    let refused = refused(&p, &mallory, "mine");
    let refused: BTreeSet<&str> = refused.iter().map(|(n, _)| n.as_str()).collect();
    let all = every_operation("mine", "mine.example");
    let allowed: BTreeSet<String> = all.iter().map(name).filter(|n| !refused.contains(n.as_str())).collect();
    assert_eq!(allowed, HARMLESS.iter().map(ToString::to_string).collect());
}

/// A token of root is for one program, which may do only what the token says.
#[test]
fn a_token_of_root_without_privileges_can_do_nothing() {
    let (p, _dir) = panel();
    let op = Op::CreateToken {
        name: "harmless".into(),
        acls: ["news".to_owned()].into(),
        expires_at: None,
        allowed_ips: vec![],
    };
    let Reply::Token { token, .. } = root(&p, op) else { panic!() };
    let auth = || Auth::Token { user: "root".into(), token: token.0.clone(), ip: HERE.parse().unwrap() };
    let refused = refused(&p, &auth, "mine");
    // Any other answer comes from behind the door.
    let closed = |e: &Failure| matches!(e, Failure::MissingPrivilege(_) | Failure::AccessDenied);
    let refused: BTreeSet<&str> = refused.iter().filter(|(_, e)| closed(e)).map(|(n, _)| n.as_str()).collect();
    let all = every_operation("mine", "mine.example");
    let allowed: BTreeSet<String> = all.iter().map(name).filter(|n| !refused.contains(n.as_str())).collect();
    // Programs have no menu. What a stranger may do, or somebody with a link or for a team user have no use here and say so.
    let harmless = HARMLESS.iter().filter(|n| !n.starts_with("Plugins("));
    let more = ["External(Begin", "Lookup(Name", "People(ChangeMe", "People(UseLink", "People(WhoseLink"];
    assert_eq!(allowed, harmless.chain(&more).map(ToString::to_string).collect());
}

fn suspend(user: &str, lock: bool) -> Op {
    Op::SuspendAccount { user: user.into(), reason: "x".into(), lock, leave_ftp: false }
}

fn unsuspend(user: &str) -> Op {
    Op::UnsuspendAccount { user: user.into() }
}

fn reason(answer: Outcome) -> String {
    match answer {
        Err(Failure::Rejected(m)) => m,
        Err(Failure::MissingPrivilege(acl)) => format!("needs {acl}"),
        other => panic!("{other:?}"),
    }
}

/// Every change counts at the next request, also in sessions and for tokens that exist already.
#[test]
fn changes_count_at_once() {
    let (p, _dir) = panel();
    let mallory = enter(&p, "mallory");
    let token = Op::CreateToken { name: "t".into(), acls: every_privilege(), expires_at: None, allowed_ips: vec![] };
    let Ok(Reply::Token { token, .. }) = ask(&p, mallory(), token) else { panic!() };
    let token = || Auth::Token { user: "mallory".into(), token: token.0.clone(), ip: HERE.parse().unwrap() };
    let ways: [&dyn Fn() -> Auth; 2] = [&mallory, &token];
    let set_owner = |user: &str, owner: &str| {
        root(&p, Op::Resellers(Reseller::SetOwner { user: user.into(), owner: owner.into() }));
    };
    for way in ways {
        ask(&p, way(), suspend("mine", false)).unwrap();
        ask(&p, way(), unsuspend("mine")).unwrap();
        // The account goes to somebody else, and comes back.
        set_owner("mine", "rita");
        assert_eq!(reason(ask(&p, way(), suspend("mine", false))), "The account does not exist.");
        set_owner("mine", "mallory");
        // It becomes a reseller itself.
        root(&p, Op::Resellers(Reseller::Add { user: "mine".into(), own_itself: false }));
        assert_eq!(reason(ask(&p, way(), suspend("mine", false))), "The account does not exist.");
        root(&p, Op::Resellers(Reseller::Remove { user: "mine".into() }));
        // A privilege goes.
        give(&p, "mallory", every_privilege().into_iter().filter(|a| a != "suspend-acct").collect());
        assert_eq!(reason(ask(&p, way(), suspend("mine", false))), "needs suspend-acct");
        give(&p, "mallory", every_privilege());
        ask(&p, way(), suspend("mine", false)).unwrap();
        ask(&p, way(), unsuspend("mine")).unwrap();
    }
    // A suspended reseller is out. Its session does not come back, its token does.
    root(&p, suspend("mallory", false));
    let password = || Auth::Password {
        user: "mallory".into(),
        password: "mallory-password".into(),
        service: Service::Admin,
        ip: HERE.parse().unwrap(),
    };
    for auth in [mallory(), token(), password()] {
        assert!(matches!(ask(&p, auth, Op::Privileges), Err(Failure::AccessDenied)));
    }
    root(&p, unsuspend("mallory"));
    assert!(ask(&p, mallory(), Op::Privileges).is_err());
    ask(&p, token(), suspend("mine", false)).unwrap();
    // So is one that is no reseller any more, and becoming one again brings no token back.
    root(&p, Op::Resellers(Reseller::Remove { user: "mallory".into() }));
    for auth in [token(), password()] {
        assert!(matches!(ask(&p, auth, Op::Privileges), Err(Failure::AccessDenied)));
    }
    root(&p, Op::Resellers(Reseller::Add { user: "mallory".into(), own_itself: false }));
    assert!(matches!(ask(&p, token(), Op::Privileges), Err(Failure::AccessDenied)));
    // The first privileges are not those from before.
    let again = enter(&p, "mallory");
    assert_eq!(reason(ask(&p, again(), unsuspend("mine"))), "needs suspend-acct");
}

#[test]
fn a_reseller_cannot_gain_power() {
    let (p, _dir) = panel();
    let mallory = enter(&p, "mallory");
    let try_it = |op: Op| reason(ask(&p, mallory(), op));
    let before = state(&p);
    let new = |owner: &str, reseller: bool, feature_list: Option<&str>| {
        let Op::Resellers(Reseller::CreateAccount { user, domain, password, contact_email, package, .. }) =
            account("carol", "")
        else {
            unreachable!()
        };
        let (owner, feature_list) = (Some(owner.into()), feature_list.map(Into::into));
        Op::Resellers(Reseller::CreateAccount {
            user,
            domain,
            password,
            contact_email,
            package,
            owner,
            reseller,
            feature_list,
            more: Default::default(),
        })
    };
    // Accounts for others, and new resellers.
    for owner in ["root", "rita", "carol", "nobody"] {
        assert_eq!(try_it(new(owner, false, None)), "needs all", "{owner}");
    }
    assert_eq!(try_it(new("mallory", true, None)), "needs all");
    // Lists of others look like lists that do not exist.
    for list in ["rita_list", "bob_list", "ghost_list"] {
        assert_eq!(try_it(new("mallory", false, Some(list))), format!("There is no feature list named “{list}”."));
    }

    // More than its own privileges, in a token.
    for acl in ["all", "suspend-acct"] {
        give(&p, "mallory", every_privilege().into_iter().filter(|a| a != "suspend-acct").collect());
        let op =
            Op::CreateToken { name: "t".into(), acls: [acl.to_owned()].into(), expires_at: None, allowed_ips: vec![] };
        ask(&p, mallory(), op).unwrap_err();
        give(&p, "mallory", every_privilege());
    }

    // Its own account belongs to root.
    let limits = || Limits { quota_mb: None, ..Default::default() };
    for op in [
        Op::ChangePackage { user: "mallory".into(), package: "mallory_big".into() },
        Op::Quota(quota::Op::Set { user: "mallory".into(), quota_mb: None }),
        Op::Quota(quota::Op::Modify {
            user: "mallory".into(),
            limits: Box::new(limits()),
            contact_email: String::new(),
            created_at: None,
        }),
        Op::Features(Feature::SetOverrides { user: "mallory".into(), settings: [("mysql".into(), Some(true))].into() }),
        Op::RemoveAccount { user: "mallory".into(), keep_dns: false },
        Op::SetPassword { user: "mallory".into(), password: Secret("without-the-old".into()) },
    ] {
        assert!(try_it(op).contains("your own account"));
    }

    // Packages of others look like packages that do not exist.
    for package in ["rita_gold", "bob_gold", "ghost_gold"] {
        let gone = format!("There is no package named “{package}”.");
        assert_eq!(try_it(Op::ChangePackage { user: "mine".into(), package: package.into() }), gone);
        assert_eq!(try_it(Op::EditPackage { name: package.into(), limits: limits() }), gone);
        assert_eq!(try_it(Op::RemovePackage { name: package.into() }), gone);
    }
    // One that everybody may use is not for changing.
    assert!(try_it(Op::EditPackage { name: "default".into(), limits: limits() }).contains("Only an administrator"));
    assert!(try_it(Op::RemovePackage { name: "default".into() }).contains("Only an administrator"));

    // Domains of others: as a zone, an alias, an addon domain and the main domain of an account.
    let taken = |name: &str| {
        let subdomain = "x.mine.example".to_owned();
        [
            Op::Domains(domains::Op::AddAlias { account: "mine".into(), domain: name.into(), on: None }),
            Op::Domains(domains::Op::AddAddon {
                account: "mine".into(),
                domain: name.into(),
                subdomain,
                docroot: None,
            }),
            Op::Dns(dns::Op::AddZone {
                zone: name.into(),
                ip: "192.0.2.66".into(),
                ipv6: None,
                template: dns::Template::Standard,
                owner: Some("mine".into()),
            }),
            Op::CreateAccount {
                user: "carol".into(),
                domain: name.into(),
                password: None,
                contact_email: String::new(),
                package: "default".into(),
            },
        ]
    };
    let host = crate::System::hostname(&p.lock().system);
    for name in ["bob.example", "www.bob.example", "new.bob.example", "dora.example", host.as_str(), "com", "co.uk"] {
        for op in taken(name) {
            let text = format!("{op:?}");
            assert!(ask(&p, mallory(), op).is_err(), "{text}");
        }
    }
    assert_eq!(state(&p), before);

    // A suspension that an administrator locked.
    root(&p, suspend("mine", true));
    ask(&p, mallory(), unsuspend("mine")).unwrap_err();
    root(&p, unsuspend("mine"));
    root(&p, suspend("mine", false));
    ask(&p, mallory(), unsuspend("mine")).unwrap();
}

/// The panel for customers knows no resellers: there, one is an account like any other.
#[test]
fn a_reseller_is_a_plain_customer_on_the_other_port() {
    let (p, _dir) = panel();
    let mallory = || Auth::Password {
        user: "mallory".into(),
        password: "mallory-password".into(),
        service: Service::Customer,
        ip: HERE.parse().unwrap(),
    };
    ask(&p, mallory(), suspend("mine", false)).unwrap_err();
    ask(&p, mallory(), Op::Db(db::Op::Databases { account: "mine".into() })).unwrap_err();
    let owned = |account: &str| Op::Resellers(Reseller::Owned { account: account.into() });
    let answer = ask(&p, mallory(), owned("mallory")).unwrap();
    let Reply::Resellers(panelkeel_proto::resellers::Reply::Owned(all)) = answer else { panic!("{answer:?}") };
    assert_eq!(all.keys().collect::<Vec<_>>(), ["mallory", "mine", "nina"]);
    ask(&p, mallory(), owned("rita")).unwrap_err();
    // And an account that is no reseller has no server management.
    let bob = Auth::Password {
        user: "bob".into(),
        password: "bob-password".into(),
        service: Service::Admin,
        ip: HERE.parse().unwrap(),
    };
    assert!(matches!(ask(&p, bob, Op::Privileges), Err(Failure::AccessDenied)));
}

#[test]
fn a_reseller_keeps_to_its_limits() {
    let (p, _dir) = panel();
    let mallory = enter(&p, "mallory");
    let add = |name: &str, disk: Option<u64>| {
        let limits = Limits { quota_mb: disk, bandwidth_mb: Some(10), ..Default::default() };
        ask(&p, mallory(), Op::AddPackage { name: name.into(), limits }).unwrap();
    };
    for (name, disk) in [("small", Some(100)), ("large", Some(900)), ("endless", None)] {
        add(name, disk);
    }
    let create = |user: &str, package: &str| {
        ask(
            &p,
            mallory(),
            Op::CreateAccount {
                user: user.into(),
                domain: format!("{user}.example"),
                password: None,
                contact_email: String::new(),
                package: package.into(),
            },
        )
    };
    let change = |user: &str, package: &str| {
        ask(&p, mallory(), Op::ChangePackage { user: user.into(), package: package.into() })
    };
    let limit = |limits: panelkeel_proto::resellers::Limits| {
        root(&p, Op::Resellers(Reseller::SetLimits { user: "mallory".into(), limits }));
    };
    // "mine" and "nina" count too.
    change("mine", "small").unwrap();
    root(&p, Op::RemoveAccount { user: "nina".into(), keep_dns: false });
    limit(panelkeel_proto::resellers::Limits { accounts: Some(2), ..Default::default() });
    create("two", "small").unwrap();
    assert!(reason(create("three", "small")).contains("highest number of accounts"));

    let resources = panelkeel_proto::resellers::Resources {
        disk_mb: 1000,
        bandwidth_mb: 1000,
        oversell_disk: false,
        oversell_bandwidth: false,
    };
    limit(panelkeel_proto::resellers::Limits { resources: Some(resources.clone()), ..Default::default() });
    assert!(reason(change("two", "endless")).contains("without a limit"));
    change("two", "large").unwrap();
    assert!(reason(create("three", "small")).contains("1000 MB"));
    // The same through the package, which all its accounts follow, and one by one.
    let bigger = Limits { quota_mb: Some(901), bandwidth_mb: Some(10), ..Default::default() };
    let edit = Op::EditPackage { name: "large".into(), limits: bigger.clone() };
    assert!(reason(ask(&p, mallory(), edit)).contains("1000 MB"));
    for op in [
        quota::Op::Set { user: "two".into(), quota_mb: Some(901) },
        quota::Op::Modify {
            user: "two".into(),
            limits: Box::new(bigger),
            contact_email: String::new(),
            created_at: None,
        },
    ] {
        assert!(reason(ask(&p, mallory(), Op::Quota(op))).contains("1000 MB"));
    }

    // With overselling only what was used counts.
    let resources = panelkeel_proto::resellers::Resources {
        oversell_bandwidth: true,
        bandwidth_mb: 20,
        disk_mb: 9000,
        ..resources
    };
    limit(panelkeel_proto::resellers::Limits { resources: Some(resources.clone()), ..Default::default() });
    create("four", "small").unwrap();
    let none = panelkeel_proto::resellers::Resources { bandwidth_mb: 0, ..resources };
    limit(panelkeel_proto::resellers::Limits { resources: Some(none), ..Default::default() });
    assert!(reason(create("five", "small")).contains("already used"));
    let more = stats::Op::Limit { user: "two".into(), megabytes: Some(11) };
    assert!(reason(ask(&p, mallory(), Op::Stats(more))).contains("already used"));

    // By package.
    limit(panelkeel_proto::resellers::Limits { by_package: true, package_numbers: true, ..Default::default() });
    let rule = |allowed, most| {
        let rule = panelkeel_proto::resellers::PackageRule { allowed, most };
        root(&p, Op::Resellers(Reseller::SetPackage { user: "mallory".into(), package: "mallory_small".into(), rule }));
    };
    rule(true, Some(1));
    assert!(reason(create("three", "small")).contains("mallory_small"));
    assert!(reason(create("three", "default")).contains("no package"));
    rule(false, None);
    assert!(reason(create("three", "small")).contains("no package"));

    // Each kind of generosity has its privilege.
    limit(Default::default());
    let limits = |change: fn(&mut Limits)| {
        let mut l = Limits { feature_list: "default".into(), ..Default::default() };
        change(&mut l);
        l
    };
    type Change = fn(&mut Limits);
    let cases: [(&str, Change); 8] = [
        ("add-pkg-shell", |l| l.shell = true),
        ("allow-unlimited-disk-pkgs", |l| l.quota_mb = None),
        ("allow-unlimited-bw-pkgs", |l| l.bandwidth_mb = None),
        ("allow-unlimited-pkgs", |l| l.databases = None),
        ("allow-emaillimits-pkgs", |l| l.email_per_hour = Some(9)),
        ("allow-addoncreate", |l| l.addon_domains = Some(9)),
        ("allow-parkedcreate", |l| l.parked_domains = Some(9)),
        ("add-pkg-ip", |l| l.dedicated_ip = true),
    ];
    for (acl, change) in cases {
        give(&p, "mallory", every_privilege().into_iter().filter(|a| a != acl).collect());
        let add = Op::AddPackage { name: "generous".into(), limits: limits(change) };
        assert_eq!(reason(ask(&p, mallory(), add)), format!("needs {acl}"));
    }
}

/// The table and the answers agree, for every operation of a customer without any feature.
#[test]
fn every_operation_needs_its_feature() {
    let (p, _dir) = panel();
    let bob = || Auth::Password {
        user: "bob".into(),
        password: "bob-password".into(),
        service: Service::Customer,
        ip: HERE.parse().unwrap(),
    };
    let Reply::Features(panelkeel_proto::features::Reply::Known(known)) = root(&p, Op::Features(Feature::Known)) else {
        panic!()
    };
    // With nothing at all, whatever still answers belongs to no feature.
    root(&p, list("nothing", &[]));
    let limits = Limits { feature_list: "nothing".into(), ..Default::default() };
    root(&p, Op::AddPackage { name: "bare".into(), limits });
    root(&p, Op::ChangePackage { user: "bob".into(), package: "bare".into() });
    let session = {
        let answer = ask(&p, bob(), Op::Session(session::Op::SignIn));
        let Ok(Reply::Session(session::Reply::Session { id, security_token, .. })) = answer else { panic!() };
        move || Auth::Session {
            id: id.0.clone(),
            security_token: security_token.0.clone(),
            service: Service::Customer,
            ip: HERE.parse().unwrap(),
        }
    };
    let saved = p.lock().store.state.clone();
    let mut used = BTreeSet::new();
    for op in every_operation("bob", "bob.example").into_iter().filter(|op| !is_sign_in_or_out(op)) {
        let rule = rule(&p.lock(), &op).features;
        let text = format!("{op:?}");
        used.extend(rule);
        let answer = ask(&p, session(), op);
        p.lock().store.state = saved.clone();
        let refusal =
            matches!(&answer, Err(Failure::Rejected(m)) if m.starts_with("The account does not have this feature"));
        assert_eq!(refusal, !rule.is_empty(), "{text}: {answer:?}");
    }
    let known: BTreeSet<&str> = known.iter().map(|f| f.id.as_str()).collect();
    // This one opens a screen, which only calls functions that have rules of their own.
    used.insert("api_shell");
    assert_eq!(used, known, "a feature that nothing needs would be a promise that is not kept");

    // The reseller that owns the account meets the same limits, and an administrator does not.
    let rita = enter(&p, "rita");
    let databases = || Op::Db(db::Op::Databases { account: "bob".into() });
    assert!(reason(ask(&p, rita(), databases())).contains("feature"));
    root(&p, databases());
    let own = |on: Option<bool>| {
        Op::Features(Feature::SetOverrides { user: "bob".into(), settings: [("mysql".to_owned(), on)].into() })
    };
    ask(&p, rita(), own(Some(true))).unwrap();
    ask(&p, session(), databases()).unwrap();
    ask(&p, rita(), own(None)).unwrap();
    ask(&p, session(), databases()).unwrap_err();
    // What is off for the whole server stays off, whatever a reseller sets.
    let all: Vec<&str> = known.iter().copied().filter(|k| *k != "mysql").collect();
    let Op::Features(Feature::WriteList { mut settings, name, write }) = list("disabled", &all) else { panic!() };
    settings.insert("mysql".into(), false);
    root(&p, Op::Features(Feature::WriteList { name, settings, write }));
    assert!(reason(ask(&p, rita(), own(Some(true)))).contains("switched"));
    root(&p, Op::ChangePackage { user: "bob".into(), package: "default".into() });
    ask(&p, session(), databases()).unwrap_err();
    root(&p, own(Some(true)));
    ask(&p, session(), databases()).unwrap();
}

#[test]
fn the_panel_password_of_root_is_only_for_root() {
    let (p, _dir) = panel();
    let set =
        |auth| ask(&p, auth, Op::SetPassword { user: "root".into(), password: Secret("panel-password-1".into()) });
    let sign_in = |user: &str, password: &str| {
        let service = panelkeel_proto::session::Service::Admin;
        let ip = HERE.parse().unwrap();
        let auth = Auth::Password { user: user.into(), password: password.into(), service, ip };
        ask(&p, auth, Op::Session(panelkeel_proto::session::Op::SignIn))
    };
    assert!(set(enter(&p, "mallory")()).is_err());
    set(Auth::LocalRoot).unwrap_err();
    root(&p, Op::SetPassword { user: "root".into(), password: Secret("panel-password-1".into()) });
    sign_in("root", "panel-password-1").unwrap();
    assert!(sign_in("mallory", "panel-password-1").is_err());
    sign_in("mallory", "mallory-password").unwrap();
}
