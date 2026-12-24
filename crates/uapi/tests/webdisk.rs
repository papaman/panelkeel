//! `WebDisk`, `Passwd`, `CPDAVD`, `CCS` and `DAV`, against the published shapes.

use panelkeel_testing::Client;
use panelkeel_uapi::{calendars, webdisk};
use serde_json::json;

const A: &str = "alice";
const PASSWORD: (&str, &str) = ("password", "Correct-Horse-7");
const DOMAIN: (&str, &str) = ("domain", "alice.example");

fn client() -> (Client, std::path::PathBuf) {
    let mut c = Client::new();
    // Documented as null, though the type says object.
    for name in [
        "WebDisk/delete_user",
        "WebDisk/set_password",
        "WebDisk/set_permissions",
        "WebDisk/set_digest_auth",
        "Passwd/set_digest_auth",
    ] {
        c.accept(name, ": null is not object");
    }
    c.good("createacct", &[("username", A), DOMAIN, ("password", "first-pass")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    let mut home = Default::default();
    c.system(|s| home = s.files.0.home(A, "/home/alice").root);
    (c, home)
}

#[test]
fn web_disks_match_the_documentation() {
    let (mut c, home) = client();
    let c = &mut c;
    let (user, login) = (("user", "one@alice.example"), ("login", "one@alice.example"));
    let new = [("user", " on+e@"), DOMAIN, ("homedir", "files/one"), PASSWORD];
    c.uapi_bad(A, "WebDisk/add_user", &[new[0], DOMAIN, new[2], ("password", "")]);
    c.uapi_bad(A, "WebDisk/add_user", &[new[0], ("domain", "bob.example"), new[2], PASSWORD]);
    c.uapi_bad(A, "WebDisk/add_user", &[new[0], DOMAIN, ("homedir", "a:b"), PASSWORD]);
    let made = c.uapi_good(A, "WebDisk/add_user", &[new[0], DOMAIN, new[2], PASSWORD, ("private", "1")]);
    assert_eq!((&made["login"], &made["perms"]), (&json!("one@alice.example"), &json!("rw")));
    assert!(home.join("files/one").is_dir());
    let rows = c.uapi_good(A, "WebDisk/list_users", &[("regex", "^ONE")]);
    assert_eq!((&rows[0]["homedir"], &rows[0]["private"]), (&json!("/home/alice/files/one"), &json!(1)));
    assert_eq!(c.uapi_good(A, "WebDisk/list_users", &[("regex", "^x")]), json!([]));
    assert_eq!(c.uapi(A, "WebDisk/list_users", &[("regex", "(")])["metadata"]["invalid_regex"], 1);

    let on = ("enabledigest", "1");
    c.uapi_bad(A, "WebDisk/set_digest_auth", &[login, on]);
    c.uapi_bad(A, "WebDisk/set_digest_auth", &[login, on, ("password", "wrong")]);
    c.uapi_good(A, "WebDisk/set_digest_auth", &[login, on, PASSWORD]);
    assert_eq!(c.uapi_good(A, "WebDisk/list_users", &[])[0]["hasdigest"], 1);
    // Documented: this name wins.
    c.uapi_good(A, "WebDisk/set_digest_auth", &[login, on, ("digestauth", "0")]);
    assert_eq!(c.uapi_good(A, "WebDisk/list_users", &[])[0]["hasdigest"], 0);
    c.uapi_good(A, "WebDisk/set_password", &[user, PASSWORD]);
    c.uapi_bad("bob", "WebDisk/set_password", &[user, PASSWORD]);
    c.uapi_good(A, "WebDisk/set_permissions", &[user, ("perms", "ro")]);
    c.uapi_bad(A, "WebDisk/set_permissions", &[user, ("perms", "rwx")]);
    let moved = c.uapi_good(A, "WebDisk/set_homedir", &[user, ("homedir", "../../etc")]);
    assert_eq!(moved["reldir"], "etc", "documented");

    assert_eq!(c.uapi_good(A, "Passwd/has_digest_auth", &[])["hasdigest"], 0);
    c.uapi_bad(A, "Passwd/set_digest_auth", &[on, PASSWORD]);
    c.uapi_good(A, "Passwd/set_digest_auth", &[on, ("password", "first-pass")]);
    assert_eq!(c.uapi_good(A, "Passwd/has_digest_auth", &[])["hasdigest"], 1);
    assert_eq!(c.api2_good(A, "WebDisk/hasdigest", &[])[0]["hasdigest"], 1);

    c.uapi_bad(A, "WebDisk/delete_user", &[user]);
    c.uapi_good(A, "WebDisk/delete_user", &[user, ("destroy", "1")]);
    assert!(!home.join("etc").exists() && home.join("files/one").exists());
    for (function, params) in [
        ("addwebdisk", &[("user", "two"), DOMAIN, ("homedir", "two"), PASSWORD][..]),
        ("listwebdisks", &[]),
        ("passwdwebdisk", &[("login", "two@alice.example"), PASSWORD]),
        ("set_digest_auth", &[("login", "two@alice.example"), on, PASSWORD]),
        ("set_homedir", &[("login", "two@alice.example"), ("homedir", "three")]),
        ("set_perms", &[("login", "two@alice.example"), ("perms", "ro")]),
        ("setstatus", &[("login", "two@alice.example"), ("on", "1")]),
        ("delwebdisk", &[("login", "two@alice.example")]),
    ] {
        c.api2_good(A, &format!("WebDisk/{function}"), params);
    }
    let all = webdisk::FUNCTIONS.iter().map(|(n, _)| format!("WebDisk/{n}")).collect::<Vec<_>>();
    c.assert_all_checked(all.iter().map(String::as_str));
    c.assert_all_checked(["Passwd/has_digest_auth", "Passwd/set_digest_auth"]);
}

#[test]
fn calendars_match_the_documentation() {
    let (mut c, home) = client();
    let c = &mut c;
    for (name, _) in calendars::CCS {
        c.accept(&format!("CCS/{name}"), ": null is not object");
    }
    // Not known to customers, and a guess would be worse.
    c.accept("DAV/get_calendar_contacts_config", ".is_self_signed: null");
    c.uapi_good(A, "Email/add_pop", &[("email", "ann@alice.example"), PASSWORD]);
    let ann = "ann@alice.example";
    let users = c.uapi_good(A, "CCS/list_users", &[]);
    assert_eq!(users.as_object().unwrap().keys().collect::<Vec<_>>(), [A, ann]);

    let work = [("account", ann), ("collection_type", "calendar"), ("path", "/calendars/ann@alice.example/work")];
    c.uapi_bad(A, "CPDAVD/manage_collection", &[work[0], work[1], work[2], ("action", "create")]);
    let name = ("name", "Work & more");
    c.uapi_good(A, "CPDAVD/manage_collection", &[work[0], work[1], work[2], ("action", "create"), name]);
    c.uapi_bad(A, "CPDAVD/manage_collection", &[work[0], work[1], work[2], ("action", "create"), name]);
    assert!(home.join(".caldav/ann@alice.example/work").is_dir());
    let color = ("calendar-color", "#ee5555");
    c.uapi_good(A, "CPDAVD/manage_collection", &[work[0], work[1], work[2], ("action", "update"), color]);
    c.uapi_good(A, "CPDAVD/manage_collection", &[work[0], ("collection_type", "tasks"), ("action", "create"), name]);
    let all = c.uapi_good(A, "CPDAVD/list_users", &[]);
    let of_ann = &all[1][ann];
    assert_eq!(
        (&of_ann["work"]["displayname"], &of_ann["work"]["calendar-color"]),
        (&json!("Work & more"), &json!("#ee5555"))
    );
    assert_eq!((&of_ann["calendar"]["protected"], &of_ann["addressbook"]["type"]), (&json!(1), &json!("VADDRESSBOOK")));
    let first = ("path", "calendar");
    c.uapi_bad(A, "CPDAVD/manage_collection", &[work[0], work[1], first, ("action", "delete")]);
    for path in ["/calendars/alice/work", "../x", "/addressbooks/ann@alice.example/work", ".properties.json"] {
        c.uapi_bad(A, "CPDAVD/manage_collection", &[work[0], work[1], ("path", path), ("action", "update"), name]);
    }
    c.uapi_bad("bob", "CPDAVD/manage_collection", &[work[0], work[1], work[2], ("action", "delete")]);

    let (from, to, one) = (("delegator", ann), ("delegatee", A), ("calendar", "work"));
    c.uapi_bad(A, "CPDAVD/add_delegate", &[from, to, ("calendar", "other")]);
    c.uapi_bad(A, "CPDAVD/add_delegate", &[from, ("delegatee", "bob"), one]);
    c.uapi_bad(A, "CPDAVD/update_delegate", &[from, to, one]);
    assert_eq!(c.uapi_good(A, "CPDAVD/add_delegate", &[from, to, one, ("readonly", "0")])["shared"], 1);
    c.uapi_good(A, "CPDAVD/update_delegate", &[from, to, one, ("readonly", "1")]);
    let list = c.uapi_good(A, "CPDAVD/list_delegates", &[]);
    assert_eq!((&list[0]["calname"], &list[0]["readonly"]), (&json!("Work & more"), &json!(1)));
    assert_eq!(c.uapi_good(A, "CCS/list_delegates", &[]), json!([]));
    c.uapi_good(A, "CPDAVD/remove_delegate", &[from, to, one]);
    c.uapi_bad(A, "CPDAVD/remove_delegate", &[from, to, one]);
    c.uapi_good(A, "CCS/add_delegate", &[from, to]);
    c.uapi_good(A, "CCS/update_delegate", &[from, to, ("readonly", "0")]);
    assert_eq!(c.uapi_good(A, "CCS/list_delegates", &[])[0]["read_only"], 0);
    c.uapi_good(A, "CCS/remove_delegate", &[from, to]);
    c.uapi_good(A, "CPDAVD/manage_collection", &[work[0], work[1], work[2], ("action", "delete")]);

    assert_eq!(c.uapi_good(A, "DAV/has_shared_global_addressbook", &[])["shared"], 0);
    assert_eq!(c.uapi_good(A, "DAV/enable_shared_global_addressbook", &[("name", ann)])["shared"], 1);
    assert_eq!(c.uapi_good(A, "DAV/has_shared_global_addressbook", &[])["shared"], 1);
    assert_eq!(c.uapi_good(A, "DAV/disable_shared_global_addressbook", &[])["shared"], 0);
    c.uapi_bad(A, "DAV/has_shared_global_addressbook", &[("name", "bob")]);
    c.uapi_good(A, "DAV/is_dav_service_enabled", &[]);
    c.uapi_good(A, "DAV/is_horde_enabled", &[]);
    let config = c.uapi_good(A, "DAV/get_calendar_contacts_config", &[("user", ann)]);
    assert_eq!(config["ssl"]["calendars"][0]["path"], "/calendars/ann@alice.example/calendar/");
    c.uapi_bad(A, "DAV/get_calendar_contacts_config", &[("user", "bob")]);

    for (module, functions) in [("CPDAVD", calendars::CPDAVD), ("CCS", calendars::CCS), ("DAV", calendars::DAV)] {
        let all = functions.iter().map(|(n, _)| format!("{module}/{n}")).collect::<Vec<_>>();
        c.assert_all_checked(all.iter().map(String::as_str));
    }
}
