//! `Team`, `TeamRoles`, `UserManager` and our `PanelKeelTeam`, against the published shapes.

use panelkeel_proto::{Auth, Op, Reply, Request, session};
use panelkeel_testing::Client;
use panelkeel_uapi::people::{OWN, TEAM, TEAM_ROLES, USER_MANAGER};
use serde_json::{Value, json};

const A: &str = "alice";
const PASSWORD: (&str, &str) = ("password", "Correct-Horse-7");
const DOMAIN: (&str, &str) = ("domain", "alice.example");

fn client() -> Client {
    let mut c = Client::new();
    for (name, _) in TEAM {
        // Documented as null, though its type says object.
        c.accept(&format!("Team/{name}"), ": null is not object");
    }
    // The published hash has room for one user only.
    c.accept("Team/list_team", "\"owner\"");
    // Four roles are a list, not one object.
    c.accept("TeamRoles/list_feature_descriptions", ": should be an object");
    for (name, _) in USER_MANAGER {
        let name = format!("UserManager/{name}");
        for at in [
            // Documented in prose: null where a kind of user does not have it.
            ".guid: null",
            ".alternate_email: null",
            ".avatar_url: null",
            ".phone_number: null",
            ".real_name: null",
            ".parent_type: null",
            ".invite_expiration: null",
            ": null is not object",
            // A service that is off has nothing more to say.
            ".quota: missing",
            ".homedir: missing",
            ".perms: missing",
            ".private: missing",
            // Published at one of two places, which differ between the functions.
            ".special: missing",
            ".enabledigest: not documented",
            // Published once as texts and once as objects.
            "merge_candidates",
            ": should be an object",
            ".accounts.",
        ] {
            c.accept(&name, at);
        }
    }
    c.accept("PanelKeelTeam/get_me", ": should be an object");
    c.good("addpkg", &[("name", "two"), ("max_team_users", "2")]);
    c.good("createacct", &[("username", A), DOMAIN, ("plan", "two"), ("password", "first-pass")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    c.system(|s| drop(s.files.0.home(A, "/home/alice")));
    c
}

fn member(c: &mut Client, name: &str) -> Value {
    let all = c.uapi_good(A, "Team/list_team", &[]);
    all.as_array().unwrap().iter().find(|m| m["username"] == name).unwrap().clone()
}

/// What a team user gets who signs in on the port for customers.
fn as_member(c: &Client, function: &str, pairs: &[(&str, &str)]) -> Option<Value> {
    let ip = "192.0.2.7".parse().unwrap();
    let (user, service) = ("dana@alice.example".into(), session::Service::Customer);
    let auth = Auth::Password { user, password: PASSWORD.1.into(), service, ip };
    let answer = c.broker.0.handle(Request { auth, op: Op::Session(session::Op::SignIn) }, false);
    let Ok(Reply::Session(session::Reply::Session { id, security_token, .. })) = answer else { return None };
    let auth = || Auth::Session { id: id.0.clone(), security_token: security_token.0.clone(), service, ip };
    let (module, name) = function.split_once('/').unwrap();
    let params = panelkeel_api::Params::new(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    match panelkeel_uapi::dispatch(module, name, A, &params, &auth, &c.broker) {
        panelkeel_uapi::Response::Answer(answer) => Some(answer),
        panelkeel_uapi::Response::AccessDenied => None,
    }
}

#[test]
fn the_team_matches_the_documentation() {
    let mut c = client();
    let c = &mut c;
    let (dana, mail) = (("user", "dana"), ("email1", "dana@else.example"));
    c.uapi_bad(A, "Team/add_team_user", &[dana, mail]);
    c.uapi_bad(A, "Team/add_team_user", &[dana, PASSWORD]);
    c.uapi_bad(A, "Team/add_team_user", &[dana, PASSWORD, mail, ("role", "email")]);
    c.uapi_bad(A, "Team/add_team_user", &[dana, PASSWORD, mail, ("roles", "root")]);
    c.uapi_bad(A, "Team/add_team_user", &[dana, PASSWORD, mail, ("expire_date", "soon")]);
    let made = c.uapi_good(
        A,
        "Team/add_team_user",
        &[
            dana,
            PASSWORD,
            mail,
            ("roles", "email, database"),
            ("expire_date", "5 days"),
            ("notes", "The new one"),
            ("services.webdisk.enabled", "1"),
            ("services.webdisk.homedir", "dana"),
            ("services.webdisk.perms", "ro"),
        ],
    );
    let row = member(c, "dana");
    assert_eq!(row["expire_date"], made);
    assert_eq!((&row["roles"], &row["notes"]), (&json!(["database", "email"]), &json!("The new one")));
    assert_eq!(row["services"], json!({ "email": "0", "ftp": 0, "webdisk": "1" }));
    assert!(!row.to_string().contains("$6$"), "no hash");
    let hash = c.uapi_good(A, "Team/list_team", &[("format", "hash")]);
    assert_eq!((&hash["owner"], &hash["users"]["dana"]["notes"]), (&json!(A), &json!("The new one")));
    assert_eq!(c.uapi_good(A, "Team/get_team_users_with_roles_count", &[]), json!({ "max": 2, "used": 1 }));

    c.uapi_good(A, "Team/cancel_expire", &[dana]);
    assert_eq!(member(c, "dana")["expire_date"], 0);
    let at = c.uapi_good(A, "Team/set_expire", &[dana, ("date", "4102444800"), ("reason", "The end")]);
    assert_eq!(at, 4102444800u64);
    c.uapi_bad(A, "Team/set_expire", &[dana, ("date", "1000")]);
    c.uapi_good(A, "Team/set_roles", &[dana, ("role", "web")]);
    c.uapi_good(A, "Team/add_roles", &[dana, ("role", "admin,email")]);
    c.uapi_good(A, "Team/remove_roles", &[dana, ("role", "web")]);
    assert_eq!(member(c, "dana")["roles"], json!(["admin", "email"]));
    c.uapi_good(A, "Team/set_roles", &[dana]);
    assert_eq!(member(c, "dana")["roles"], json!([]));
    c.uapi_good(A, "Team/set_contact_email", &[dana, ("email2", "second@else.example")]);
    c.uapi_bad(A, "Team/set_contact_email", &[dana]);
    c.uapi_bad(A, "Team/set_contact_email", &[dana, ("email1", "no address")]);
    c.uapi_good(A, "Team/set_locale", &[dana, ("locale", "en")]);
    c.uapi_bad(A, "Team/set_locale", &[dana, ("locale", "xx")]);
    c.uapi_good(A, "Team/set_notes", &[dana, ("notes", "")]);
    c.uapi_good(A, "Team/set_password", &[dana, PASSWORD]);
    c.uapi_good(A, "Team/password_reset_request", &[dana]);
    c.uapi_good(
        A,
        "Team/edit_team_user",
        &[dana, ("set_role", "email"), ("notes", "Again"), ("services.webdisk.perms", "rw")],
    );
    let row = member(c, "dana");
    assert_eq!((&row["roles"], &row["notes"]), (&json!(["email"]), &json!("Again")));
    assert_eq!(row["secondary-contact-email"], "second@else.example");

    let configuration = c.uapi_good(A, "TwoFactorAuth/get_team_user_configuration", &[("team_user", "dana")]);
    assert_eq!(configuration["is_enabled"], 0);
    c.uapi_bad(A, "TwoFactorAuth/get_team_user_configuration", &[("team_user", "nobody")]);

    // The user is there only for the roles.
    let roles = c.uapi_good(A, "TeamRoles/list_feature_descriptions", &[]);
    assert_eq!(roles.as_array().unwrap().len(), 4);
    assert_eq!(as_member(c, "PanelKeelTeam/get_me", &[]).unwrap()["data"]["username"], "dana");
    assert_eq!(as_member(c, "PanelKeelTeam/change_me", &[("email2", "")]).unwrap()["status"], 1);
    assert_eq!(as_member(c, "Email/list_forwarders", &[DOMAIN]).unwrap()["status"], 1);
    for (function, params) in [
        ("Team/list_team", &[][..]),
        ("Team/add_roles", &[dana, ("role", "admin")]),
        ("Team/set_password", &[dana, PASSWORD]),
        ("UserManager/list_users", &[]),
        ("PanelKeelTeam/get_history", &[]),
        ("Mysql/list_databases", &[]),
        ("WebDisk/list_users", &[]),
        ("Tokens/create_full_access", &[("name", "x")]),
        ("CPDAVD/list_users", &[]),
    ] {
        let answer = as_member(c, function, params).unwrap();
        assert!(answer["errors"][0].as_str().is_some_and(|e| e.contains("role")), "{function}: {answer}");
    }
    c.good("set_tweaksetting", &[("key", "enable_api_log"), ("value", "1")]);
    as_member(c, "Email/list_forwarders", &[DOMAIN]).unwrap();
    let history = c.uapi_good(A, "PanelKeelTeam/get_history", &[]);
    assert_eq!(history["enabled"], 1);
    let calls = history["calls"].as_array().unwrap();
    let of_dana = calls.iter().find(|e| e["user"] == "dana@alice.example").unwrap();
    assert_eq!((&of_dana["call"], &of_dana["origin"]), (&json!("Email::list_forwarders"), &json!("screen")));
    c.uapi_good(A, "PanelKeelTeam/get_me", &[]);
    c.accept("PanelKeelTeam/change_me", "");
    c.uapi_bad(A, "PanelKeelTeam/change_me", &[("locale", "en")]);

    c.uapi_good(A, "Team/suspend_team_user", &[dana, ("reason", "On leave")]);
    assert_eq!(member(c, "dana")["suspend_reason"], "On leave");
    assert_eq!(as_member(c, "Email/list_forwarders", &[DOMAIN]), None);
    c.uapi_bad(A, "Team/set_password", &[dana, PASSWORD]);
    c.uapi_good(A, "Team/reinstate_team_user", &[dana]);
    assert!(as_member(c, "Email/list_forwarders", &[DOMAIN]).is_some());
    c.uapi_bad("bob", "Team/remove_team_user", &[dana]);
    c.uapi_good(A, "Team/remove_team_user", &[dana]);
    assert_eq!(c.uapi_good(A, "Team/list_team", &[]), json!([]));
    assert_eq!(as_member(c, "Email/list_forwarders", &[DOMAIN]), None);

    let all = TEAM.iter().map(|(n, _)| format!("Team/{n}")).collect::<Vec<_>>();
    c.assert_all_checked(all.iter().map(String::as_str));
    assert_eq!(TEAM_ROLES.len() + OWN.len(), 4);
}

#[test]
fn users_match_the_documentation() {
    let mut c = client();
    let c = &mut c;
    let eve = ("username", "eve");
    let (full, disk) = (("full_username", "eve@alice.example"), ("services.webdisk.enabled", "1"));
    assert_eq!(c.uapi_good(A, "UserManager/check_account_conflicts", &[full])["conflict"], 0);
    c.uapi_bad(A, "UserManager/create_user", &[eve, DOMAIN]);
    c.uapi_bad(A, "UserManager/create_user", &[eve, ("domain", "bob.example"), PASSWORD]);
    c.uapi_bad(A, "UserManager/create_user", &[eve, DOMAIN, PASSWORD, ("type", "cpanel")]);
    let made = c.uapi_good(A, "UserManager/create_user", &[eve, DOMAIN, PASSWORD, ("real_name", "Eve"), disk]);
    assert_eq!(
        (&made["type"], &made["real_name"], &made["synced_password"]),
        (&json!("sub"), &json!("Eve"), &json!(1))
    );
    assert_eq!(made["services"]["webdisk"]["homedir"], "/eve");
    assert_eq!(made["services"]["ftp"]["enabled"], 0);
    let phone = c.uapi(A, "UserManager/edit_user", &[eve, DOMAIN, ("phone_number", "+15551234567")]);
    assert!(phone["warnings"][0].as_str().unwrap().contains("phone_number"));
    let guid = made["guid"].as_str().unwrap();
    assert_eq!(c.uapi_good(A, "UserManager/lookup_user", &[("guid", guid)])["username"], "eve");
    c.uapi_bad("bob", "UserManager/lookup_user", &[("guid", guid)]);
    assert_eq!(c.uapi_good(A, "UserManager/check_account_conflicts", &[full])["conflict"], 1);
    let changed = c.uapi_good(
        A,
        "UserManager/edit_user",
        &[eve, DOMAIN, ("alternate_email", "eve@else.example"), ("services.webdisk.perms", "ro")],
    );
    assert_eq!((&changed["real_name"], &changed["services"]["webdisk"]["perms"]), (&json!("Eve"), &json!("ro")));

    let out = c.uapi_good(A, "UserManager/unlink_service_account", &[eve, DOMAIN, ("service", "webdisk")]);
    assert_eq!(out["merge_candidates"][0]["services"]["webdisk"]["enabled"], 1);
    let kind = ("type", "webdisk");
    assert_eq!(c.uapi_good(A, "UserManager/lookup_service_account", &[full, kind])["type"], "service");
    c.uapi_bad(A, "UserManager/lookup_service_account", &[full, ("type", "email")]);
    c.uapi_good(A, "UserManager/dismiss_merge", &[eve, DOMAIN, ("services.webdisk.dismiss", "1")]);
    c.uapi_bad(A, "UserManager/dismiss_merge", &[eve, DOMAIN]);
    let list = c.uapi_good(A, "UserManager/list_users", &[]);
    assert_eq!(
        (&list[0]["type"], &list[1]["type"], list.as_array().unwrap().len()),
        (&json!("cpanel"), &json!("sub"), 2)
    );
    assert_eq!(list[1]["dismissed_merge_candidates"].as_array().unwrap().len(), 1);
    assert_eq!(c.uapi_good(A, "UserManager/list_users", &[("flat", "1")]).as_array().unwrap().len(), 3);
    let merged = c.uapi_good(A, "UserManager/merge_service_account", &[eve, DOMAIN, ("services.webdisk.merge", "1")]);
    assert_eq!(merged["services"]["webdisk"]["enabled"], 1);
    c.uapi_bad("bob", "UserManager/delete_user", &[eve, DOMAIN]);
    c.uapi_good(A, "UserManager/unlink_service_account", &[eve, DOMAIN, ("service", "webdisk")]);
    let left = c.uapi_good(A, "UserManager/delete_user", &[eve, DOMAIN]);
    assert_eq!(left["type"], "service", "a login that did not belong to the user stays");
    c.uapi_bad(A, "UserManager/delete_user", &[eve, DOMAIN]);

    c.uapi_bad(A, "UserManager/change_password", &[("oldpass", "wrong"), ("newpass", "Correct-Horse-7")]);
    c.uapi_good(A, "UserManager/change_password", &[("oldpass", "first-pass"), ("newpass", "Correct-Horse-7")]);

    let all = USER_MANAGER.iter().map(|(n, _)| format!("UserManager/{n}")).collect::<Vec<_>>();
    c.assert_all_checked(all.iter().map(String::as_str));
}
