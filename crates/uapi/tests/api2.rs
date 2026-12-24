//! Every function of the older API 2, against the names and kinds in its published examples.

use panelkeel_testing::Client;
use panelkeel_uapi::api2;
use serde_json::{Value, json};

const DOMAIN: (&str, &str) = ("domain", "alice.example");

fn client() -> Client {
    let mut c = Client::new();
    c.good("addpkg", &[("name", "gold"), ("maxsub", "5"), ("maxaddon", "2"), ("maxpark", "2")]);
    let plan = ("plan", "gold");
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example"), ("password", "correct-horse"), plan]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    c
}

fn count(rows: &Value) -> usize {
    rows.as_array().unwrap().len()
}

fn domains(c: &mut Client) {
    // Its text says that the status is “not redirected” or an address, and its type says Boolean.
    for f in ["AddonDomain/listaddondomains", "Park/listaddondomains", "Park/listparkeddomains"] {
        c.accept(f, ".status");
        for field in [".can_https_redirect: missing", ".is_https_redirecting: missing", ".all_aliases_valid: missing"] {
            c.accept(f, field);
        }
    }
    // The same list as the other function's, which has it.
    c.accept("Park/listaddondomains", ".web_subdomain_aliases: not");
    c.accept("SubDomain/listsubdomains", ".status");
    // The table has a field for it, and the example a bare value.
    c.accept("SubDomain/validregex", " is not text");
    // Documented for addon domains.
    c.accept("AddonDomain/addaddondomain", ".domain: ");
    let sub = [("domain", "shop"), ("rootdomain", "alice.example"), ("dir", "public_html/shop")];
    assert_eq!(c.api2_good("alice", "SubDomain/addsubdomain", &sub)[0]["result"], 1);
    let again = c.api2("alice", "SubDomain/addsubdomain", &sub);
    assert_eq!((&again["event"]["result"], &again["data"][0]["result"]), (&json!(0), &json!(0)));
    assert!(again["error"].as_str().unwrap().contains("exists already"));
    let names = (&again["apiversion"], &again["func"], &again["module"]);
    assert_eq!(names, (&json!(2), &json!("addsubdomain"), &json!("SubDomain")));
    assert_eq!(
        c.api2_good("alice", "SubDomain/listsubdomains", &[("return_https_redirect_status", "1")]),
        json!([{
            "domainkey": "shop_alice.example", "rootdomain": "alice.example", "status": "not redirected",
            "is_https_redirecting": "0", "can_https_redirect": "0", "all_aliases_valid": "0", "subdomain": "shop",
            "reldir": "home:public_html/shop", "basedir": "public_html/shop", "dir": "/home/alice/public_html/shop",
            "domain": "shop.alice.example", "web_subdomain_aliases": "1",
        }])
    );
    let moved = [("subdomain", "shop"), ("rootdomain", "alice.example"), ("dir", "shop")];
    assert_eq!(
        c.api2_good("alice", "SubDomain/changedocroot", &moved),
        json!([{ "reason": "", "result": 1, "dir": "/home/alice/public_html/shop", "reldir": "home:public_html/shop" }])
    );
    c.api2_good("alice", "SubDomain/getreservedsubdomains", &[]);
    c.api2_good("alice", "SubDomain/validregex", &[]);
    let addon = [("newdomain", "second.example"), ("subdomain", "second"), ("dir", "second")];
    c.api2_good("alice", "AddonDomain/addaddondomain", &addon);
    c.api2_good("alice", "Park/park", &[("domain", "third.example")]);
    let addons = c.api2_good("alice", "AddonDomain/listaddondomains", &[]);
    assert_eq!(addons[0]["fullsubdomain"], "second.alice.example");
    assert_eq!(c.api2_good("alice", "Park/listaddondomains", &[]), addons);
    assert_eq!(c.api2_good("alice", "Park/listparkeddomains", &[])[0]["domain"], "third.example");
    let names = json!([{ "domain": "alice.example, second.example, third.example" }]);
    assert_eq!(c.api2_good("alice", "DomainLookup/getbasedomains", &[]), names);
    assert_eq!(c.api2_good("alice", "DomainLookup/countbaseddomains", &[]), json!([{ "count": 3 }]));
    assert_eq!(c.api2_good("alice", "DomainLookup/getmaindomain", &[]), json!([{ "main_domain": "alice.example" }]));
    let root = c.api2_good("alice", "DomainLookup/getdocroot", &[("domain", "second.example")]);
    assert_eq!(root[0]["reldocroot"], "public_html/second");
    assert_eq!(count(&c.api2_good("alice", "DomainLookup/getdocroots", &[])), 5);

    let redirect = [DOMAIN, ("redirect", "https://elsewhere.example/"), ("src", "/")];
    c.uapi_good("alice", "Mime/add_redirect", &redirect);
    assert_eq!(count(&c.api2_good("alice", "Mime/listredirects", &[])), 1);
    let to = json!([{ "domain": "alice.example", "url": "https://elsewhere.example/" }]);
    assert_eq!(c.api2_good("alice", "Mime/redirectname", &[DOMAIN]), to);
    assert_eq!(c.api2_good("alice", "Mime/redirectname", &[("domain", "third.example")])[0]["url"], Value::Null);
    c.api2_bad("alice", "Mime/redirectname", &[("domain", "bob.example")]);
}

fn remove_domains(c: &mut Client) {
    c.api2_good("alice", "Park/unpark", &[("domain", "third.example")]);
    let addon = [("domain", "second.example"), ("subdomain", "second_alice.example")];
    c.api2_good("alice", "AddonDomain/deladdondomain", &addon);
    c.api2_good("alice", "SubDomain/delsubdomain", &[("domain", "shop.alice.example")]);
}

fn mailboxes(c: &mut Client) {
    let info = [("email", "info"), DOMAIN];
    let made = c.api2_good("alice", "Email/addpop", &[&info[..], &[("password", "12345luggage")]].concat());
    assert_eq!(made, json!([{ "reason": "OK", "result": 1 }]));
    c.api2_bad("alice", "Email/addpop", &[&info[..], &[("password", "12345luggage")]].concat());
    let foreign = [("email", "x"), ("domain", "bob.example"), ("password", "12345luggage")];
    c.api2_bad("alice", "Email/addpop", &foreign);
    c.api2_bad("alice", "Email/addpop", &[("email", "x@alice.example"), ("password", "12345luggage")]);
    c.api2_good("alice", "Email/passwdpop", &[&info[..], &[("password", "67890luggage")]].concat());
    c.api2_good("alice", "Email/editquota", &[&info[..], &[("quota", "300")]].concat());
    assert!(c.api2_bad("alice", "Email/editquota", &info).contains("quota"));
    let second = [("email", "sales"), DOMAIN, ("password", "12345luggage"), ("quota", "0")];
    c.api2_good("alice", "Email/addpop", &second);

    for f in ["listpops", "listpopssingle"] {
        assert_eq!(count(&c.api2_good("alice", &format!("Email/{f}"), &[("regex", "info")])), 1);
    }
    let rows = c.api2_good("alice", "Email/listpopswithdisk", &[DOMAIN]);
    assert_eq!((count(&rows), &rows[0]["diskquota"]), (2, &json!(300)));
    assert_eq!(count(&c.api2_good("alice", "Email/listpopswithdisk", &[("nearquotaonly", "1")])), 0);
    // The example of the documentation.
    let small = [
        DOMAIN,
        ("api2_filter", "1"),
        ("api2_filter_column", "diskquota"),
        ("api2_filter_term", "350"),
        ("api2_filter_type", "lt_handle_unlimited"),
        ("api2_nonsense", "1"),
    ];
    let answer = c.api2("alice", "Email/listpopswithdisk", &small);
    assert_eq!((count(&answer["data"]), &answer["records_before_filter"]), (1, &json!(2)));
    assert_eq!(answer["event"]["reason"], "“api2_nonsense” had no effect.");
    assert_eq!(c.api2("alice", "Email/listpops", &[("api2_paginate", "1")])["paginate"]["total_results"], 3);
    c.api2_bad(
        "alice",
        "Email/listpops",
        &[("api2_filter", "1"), ("api2_filter_column", "x"), ("api2_filter_type", "y")],
    );

    assert_eq!(c.api2_good("alice", "Email/accountname", &[]), json!([{ "account": "alice" }]));
    c.api2_good("alice", "Email/getdiskusage", &[("user", "info"), DOMAIN]);
    c.api2_good("alice", "Email/get_default_email_quota", &[]);
    c.api2_good("alice", "Email/get_max_email_quota", &[]);
    c.api2_good("alice", "Email/fetchcharmaps", &[]);
    assert_eq!(count(&c.api2_good("alice", "Email/listmaildomains", &[])), 5);
    assert_eq!(count(&c.api2_good("alice", "Email/listmaildomains", &[("skipmain", "1")])), 4);
    c.api2_good("alice", "Email/delpop", &[("email", "sales"), DOMAIN]);
}

fn forwarders_and_answers(c: &mut Client) {
    let forward = [DOMAIN, ("email", "a"), ("fwdopt", "fwd"), ("fwdemail", "b@elsewhere.example")];
    assert_eq!(c.api2_good("alice", "Email/addforward", &forward)[0]["forward"], "b@elsewhere.example");
    assert_eq!(count(&c.api2_good("alice", "Email/listforwards", &[])), 1);
    assert_eq!(count(&c.api2_good("alice", "Email/listforwards", &[("domain", "third.example")])), 0);
    let which = [("email", "a@alice.example"), ("emaildest", "b@elsewhere.example")];
    c.api2_good("alice", "Email/delforward", &which);
    c.api2_bad("alice", "Email/delforward", &which);

    c.api2_good("alice", "Email/adddomainforward", &[("domain", "third.example"), ("destdomain", "x.example")]);
    let there = json!([{ "dest": "third.example", "forward": "x.example" }]);
    assert_eq!(c.api2_good("alice", "Email/listdomainforwards", &[("domain", "third.example")]), there);

    assert_eq!(c.api2_good("alice", "Email/checkmaindiscard", &[DOMAIN]), json!([{ "status": 0 }]));
    c.api2_good("alice", "Email/setdefaultaddress", &[DOMAIN, ("fwdopt", "blackhole")]);
    assert_eq!(c.api2_good("alice", "Email/checkmaindiscard", &[DOMAIN]), json!([{ "status": 1 }]));
    assert_eq!(count(&c.api2_good("alice", "Email/listdefaultaddresses", &[("user", "alice")])), 5);
    c.api2_bad("alice", "Email/listdefaultaddresses", &[("user", "bob")]);

    let answer =
        [("email", "info"), DOMAIN, ("from", "Info"), ("subject", "Away"), ("body", "Later"), ("interval", "8")];
    c.uapi("alice", "Email/add_auto_responder", &answer);
    let got = c.api2_good("alice", "Email/fetchautoresponder", &[("email", "info@alice.example")]);
    assert_eq!((&got[0]["subject"], &got[0]["stop"]), (&json!("Away"), &Value::Null));
    assert_eq!(count(&c.api2_good("alice", "Email/listautoresponders", &[])), 1);
}

fn filters(c: &mut Client) {
    // “null” is documented for the last rule, as a text in one place and as nothing in another.
    let name = ("filtername", "coffee");
    assert_eq!(c.api2_good("alice", "Email/filtername", &[]), json!([{ "filtername": "Rule 1" }]));
    let rule = [
        name,
        ("part1", "$header_from:"),
        ("match1", "is"),
        ("val1", "user@example.com"),
        ("action1", "save"),
        ("dest1", "/dev/null"),
    ];
    assert_eq!(c.api2_good("alice", "Email/storefilter", &rule)[0]["ok"], 1);
    let old = json!([{ "dest": "/dev/null", "nicedest": "Discard", "filter": "$header_from: is “user@example.com”" }]);
    assert_eq!(c.api2_good("alice", "Email/listfilters", &[]), old);
    assert_eq!(c.api2_good("alice", "Email/filterlist", &[])[0]["filtername"], "coffee");
    assert_eq!(c.api2_good("alice", "Email/loadfilter", &[name])[0]["rules"][0]["number"], 1);
    assert_eq!(c.api2_good("alice", "Email/disablefilter", &[name]), json!([{ "filtername": "coffee", "updated": 1 }]));
    c.api2_good("alice", "Email/enablefilter", &[name]);
    c.api2_good("alice", "Email/storefilter", &[&[("filtername", "Rule 3")], &rule[1..]].concat());
    // “Rule 3” would be next by counting, and is taken.
    assert_eq!(c.api2_good("alice", "Email/filtername", &[])[0]["filtername"], "Rule 4");
    let order = [("mailbox", "alice"), ("filter1", "Rule 3"), ("filter2", "coffee")];
    assert_eq!(c.api2_good("alice", "Email/reorderfilters", &order), json!([{ "ok": 1 }]));
    c.api2_good("alice", "Email/deletefilter", &[name]);
    c.api2_bad("alice", "Email/deletefilter", &[name]);
}

fn exchangers_and_senders(c: &mut Client) {
    let new = [DOMAIN, ("exchange", "mx.elsewhere.example"), ("preference", "20")];
    c.api2_good("alice", "Email/addmx", &new);
    c.api2_bad("alice", "Email/addmx", &new);
    let other = [DOMAIN, ("newmx", "mx2.elsewhere.example"), ("priority", "30"), ("oldmx", "x")];
    assert_eq!(c.api2("alice", "Email/addmx", &other)["event"]["reason"], "“oldmx” had no effect.");
    let changed = [&new[..2], &[("preference", "25"), ("oldexchange", "mx.elsewhere.example")]].concat();
    c.api2_good("alice", "Email/changemx", &changed);
    c.api2_good("alice", "Email/delmx", &[new[0], new[1], ("preference", "25")]);
    c.api2_bad("alice", "Email/delmx", &[new[0], new[1], ("preference", "25")]);
    c.api2_bad("alice", "Email/addmx", &[("domain", "bob.example"), new[1], new[2]]);
    for f in ["listmx", "listmxs"] {
        let rows = c.api2_good("alice", &format!("Email/{f}"), &[DOMAIN]);
        assert!(count(&rows[0]["entries"]) >= 1, "{rows}");
    }
    c.api2_good("alice", "Email/setmxcheck", &[DOMAIN, ("mxcheck", "local")]);
    c.api2_good("alice", "Email/setalwaysaccept", &[DOMAIN, ("mxcheck", "remote")]);
    let now = json!([{ "domain": "alice.example", "mxcheck": "remote", "alwaysaccept": 0 }]);
    for f in ["getmxcheck", "getalwaysaccept"] {
        assert_eq!(c.api2_good("alice", &format!("Email/{f}"), &[DOMAIN]), now);
    }

    assert_eq!(
        c.api2_good("alice", "Email/set_email_signing", &[("dkim", "off")]),
        json!([0, "DKIM signing disabled"])
    );
    assert_eq!(c.api2_good("alice", "Email/get_email_signing", &[]), json!(["dkim_available", 1, "dkim", 0]));
    assert_eq!(c.api2_good("alice", "Email/set_email_signing", &[("dkim", "1")]), json!([1, "DKIM signing enabled"]));
    c.api2_bad("alice", "Email/set_email_signing", &[("dkim", "maybe")]);

    let state = |on| json!([{ "installed": on, "active": on }]);
    c.api2_good("alice", "SPFUI/uninstall", &[]);
    assert_eq!(c.api2_good("alice", "SPFUI/installed", &[]), state(0));
    assert_eq!(c.api2_good("alice", "SPFUI/get_raw_record", &[]), json!([{ "record": "" }]));
    c.api2_good("alice", "SPFUI/install", &[("user", "alice")]);
    assert_eq!(c.api2_good("alice", "SPFUI/installed", &[]), state(1));
    let record = c.api2_good("alice", "SPFUI/get_raw_record", &[])[0]["record"].clone();
    let ip = c.api2_good("alice", "SPFUI/getmainserverip", &[])[0]["mainserverip"].clone();
    assert!(record.as_str().unwrap().contains(ip.as_str().unwrap()), "{record}");
    c.api2_good("alice", "SPFUI/available", &[]);
    c.api2_bad("alice", "SPFUI/install", &[("user", "bob")]);
}

fn zones(c: &mut Client) {
    let good = |c: &mut Client, function: &str, pairs: &[(&str, &str)]| {
        let all = [&[DOMAIN], pairs].concat();
        c.api2_good("alice", &format!("ZoneEdit/{function}"), &all)
    };
    let added = good(c, "add_zone_record", &[("name", "test"), ("type", "TXT"), ("txtdata", "a \"b\"")]);
    assert_eq!(added[0]["result"]["status"], 1);
    good(
        c,
        "add_zone_record",
        &[("name", "own.alice.example."), ("type", "A"), ("address", "192.0.2.7"), ("ttl", "60")],
    );
    for (kind, values) in [
        ("AAAA", &[("address", "2001:db8::1")][..]),
        ("CAA", &[("flag", "0"), ("tag", "issue"), ("value", "ca.example")]),
        ("CNAME", &[("cname", "alice.example")]),
        ("SRV", &[("priority", "1"), ("weight", "2"), ("port", "3"), ("target", "alice.example")]),
    ] {
        let name = format!("t{}", kind.to_lowercase());
        good(c, "add_zone_record", &[&[("name", name.as_str()), ("type", kind)], values].concat());
    }
    // The example shows no SRV record.
    c.accept("ZoneEdit/fetchzone_records", "\"type\":\"SRV\"");
    c.accept("ZoneEdit/fetchzone", "\"type\":\"SRV\"");
    let rows = good(c, "fetchzone_records", &[]);
    let kinds: std::collections::BTreeSet<_> =
        rows.as_array().unwrap().iter().map(|r| r["type"].as_str().unwrap().to_owned()).collect();
    for kind in ["SOA", "NS", "A", "AAAA", "CAA", "CNAME", "MX", "SRV", "TXT"] {
        assert!(kinds.contains(kind), "{kind} is not in {kinds:?}");
    }
    assert_eq!(good(c, "fetchzone", &[])[0]["record"], rows);
    let found = good(c, "fetchzone_records", &[("name", "test.alice.example"), ("type", "TXT")]);
    assert_eq!((count(&found), &found[0]["txtdata"]), (1, &json!("a \"b\"")));
    let own = good(c, "fetchzone_records", &[("customonly", "1")]);
    let names: Vec<_> = own.as_array().unwrap().iter().map(|r| r["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["own.alice.example.", "tcname.alice.example."]);

    let line = own[0]["line"].to_string();
    let edit = [("line", line.as_str()), ("name", "own"), ("type", "A"), ("address", "192.0.2.8")];
    good(c, "edit_zone_record", &edit);
    let row = good(c, "fetchzone_records", &[("line", &line)]);
    assert_eq!((&row[0]["address"], &row[0]["ttl"]), (&json!("192.0.2.8"), &json!(60)));
    good(c, "remove_zone_record", &[("line", &line)]);
    assert_eq!(count(&good(c, "fetchzone_records", &[("address", "192.0.2.8")])), 0);

    let all = c.api2_good("alice", "ZoneEdit/fetchzones", &[])[0]["zones"].clone();
    assert_eq!(all.as_object().unwrap().len(), 3);
    let text = all["alice.example"].to_string();
    assert!(text.contains(r#"test.alice.example.\t14400\tIN\tTXT\t\"a \\\"b\\\"\""#), "{text}");

    let lines = c.api2_good("alice", "Net/dnszone", &[("host", "alice.example")]).to_string();
    assert!(lines.contains(r"\tIN\tA\t") && lines.contains(r"\tIN\tNS\t") && !lines.contains("TXT"), "{lines}");
    c.api2_bad("alice", "Net/dnszone", &[("host", "bob.example")]);
    let names = c.api2_good("alice", "ZoneEdit/fetch_cpanel_generated_domains", &[]);
    assert!(count(&names) > 3 && names[0]["domain"] == "", "{names}");

    let foreign = ("domain", "bob.example");
    c.api2_bad("alice", "ZoneEdit/resetzone", &[foreign]);
    c.accept("ZoneEdit/resetzone", "checkmx");
    assert_eq!(c.api2_good("alice", "ZoneEdit/resetzone", &[DOMAIN])[0]["result"]["status"], 1);
    for f in ["fetchzone", "fetchzone_records"] {
        c.api2_bad("alice", &format!("ZoneEdit/{f}"), &[foreign]);
    }
    c.api2_bad("alice", "ZoneEdit/add_zone_record", &[foreign, ("name", "x"), ("type", "A"), ("address", "192.0.2.7")]);
    c.api2_bad("alice", "ZoneEdit/remove_zone_record", &[foreign, ("line", "1")]);
    c.api2_bad("alice", "ZoneEdit/remove_zone_record", &[DOMAIN, ("line", "0")]);
}

fn mysql(c: &mut Client) {
    let one = json!([1]);
    let (db, user) = (("db", "alice_shop"), ("dbuser", "alice_app"));
    let password = ("password", "12345luggage");
    assert_eq!(c.api2_good("alice", "MysqlFE/createdb", &[db]), one);
    assert!(c.api2_bad("alice", "MysqlFE/createdb", &[]).contains("“db”"), "the older name");
    c.api2_good("bob", "MysqlFE/createdb", &[("db", "bob_shop")]);
    c.api2_bad("alice", "MysqlFE/deletedb", &[("db", "bob_shop")]);
    assert_eq!(c.api2_good("alice", "MysqlFE/createdbuser", &[user, password]), one);
    assert_eq!(c.api2_good("alice", "MysqlFE/changedbuserpassword", &[user, ("password", "67890luggage")]), one);
    assert_eq!(c.api2_good("alice", "MysqlFE/dbuserexists", &[user]), one);
    assert_eq!(c.api2_good("alice", "MysqlFE/dbuserexists", &[("dbuser", "alice_none")]), json!([0]));
    let some = [db, user, ("privileges", "SELECT,CREATE VIEW")];
    assert_eq!(c.api2_good("alice", "MysqlFE/setdbuserprivileges", &some), one);
    let has = c.api2_good("alice", "MysqlFE/getdbuserprivileges", &[db, user]);
    assert_eq!(count(&has), 2);
    c.accept("MysqlFE/userdbprivs", "");
    assert_eq!(c.api2_good("alice", "MysqlFE/userdbprivs", &[db, user]), json!([{ "SELECT": 1, "CREATE VIEW": 1 }]));
    let pair = json!([{ "db": "alice_shop", "user": "alice_app" }]);
    assert_eq!(c.api2_good("alice", "MysqlFE/listusersindb", &[db]), pair);
    c.api2_bad("alice", "MysqlFE/listusersindb", &[("db", "bob_shop")]);
    assert_eq!(c.api2_good("alice", "MysqlFE/listdbs", &[("regex", "shop")])[0]["userlist"], pair);
    assert_eq!(count(&c.api2_good("alice", "MysqlFE/listdbs", &[("regex", "x")])), 0);
    assert_eq!(c.api2_good("alice", "MysqlFE/listusers", &[])[0]["dblist"], pair);
    assert_eq!(c.api2_good("alice", "MysqlFE/listdbsbackup", &[]), json!([{ "db": "alice_shop" }]));
    assert_eq!(c.api2_good("alice", "MysqlFE/getalldbsinfo", &[])[0]["dbusers"], json!(["alice_app"]));
    assert_eq!(c.api2_good("alice", "MysqlFE/getalldbusersanddbs", &[])[0]["dbs"], json!(["alice_shop"]));
    for which in [&[][..], &[db]] {
        assert_eq!(c.api2_good("alice", "MysqlFE/getdbusers", which), json!(["alice_app"]));
    }
    assert_eq!(count(&c.api2_good("alice", "MysqlFE/getmysqlprivileges", &[])), 18);
    assert_eq!(count(&c.api2_good("alice", "MysqlFE/getmysqlserverprivileges", &[])), 18);
    let host = ("host", "192.0.2.%");
    c.api2_good("alice", "MysqlFE/authorizehost", &[host]);
    assert_eq!(c.api2_good("alice", "MysqlFE/gethosts", &[]), json!(["192.0.2.%"]));
    assert_eq!(c.api2_good("alice", "MysqlFE/listhosts", &[])[0]["uri_host"], "192.0.2.%25");
    c.api2_good("alice", "MysqlFE/deauthorizehost", &[host]);
    c.api2_good("alice", "MysqlFE/revokedbuserprivileges", &[db, user]);
    c.api2_good("alice", "MysqlFE/deletedbuser", &[user]);
    c.api2_good("alice", "MysqlFE/deletedb", &[db]);
    assert_eq!(c.api2_good("alice", "DBmap/status", &[]), json!([{ "prefix": 1 }]));
}

fn postgresql(c: &mut Client) {
    let (db, user) = ("alice_pg", "alice_pguser");
    c.uapi("alice", "Postgresql/create_database", &[("name", db)]);
    c.uapi("alice", "Postgresql/create_user", &[("name", user), ("password", "12345luggage")]);
    c.uapi("alice", "Postgresql/grant_all_privileges", &[("database", db), ("user", user)]);
    let pair = json!([{ "db": db, "user": user }]);
    assert_eq!(c.api2_good("alice", "Postgres/listdbs", &[])[0]["userlist"], pair);
    assert_eq!(c.api2_good("alice", "Postgres/listusers", &[])[0]["dblist"], pair);
    assert_eq!(c.api2_good("alice", "Postgres/listusersindb", &[]), pair);
    assert_eq!(count(&c.api2_good("alice", "Postgres/listusersindb", &[("db", "bob_pg")])), 0);
    assert_eq!(c.api2_good("alice", "Postgres/userexists", &[("user", user)]), json!([{ "userexists": 1 }]));
}

fn certificates(c: &mut Client) {
    let host = ("host", "alice.example");
    let key = c.api2_good("alice", "SSL/genkey", &[host, ("keysize", "2048")])[0]["key"].clone();
    assert!(key.as_str().unwrap().starts_with("-----BEGIN"));
    let subject = [host, ("city", "Athens"), ("state", "Attica"), ("country", "GR"), ("company", "Alice")];
    c.api2_good("alice", "SSL/gencsr", &subject);
    let with_password = [&subject[..], &[("password", "secret")]].concat();
    assert_eq!(c.api2("alice", "SSL/gencsr", &with_password)["event"]["reason"], "“password” had no effect.");
    c.api2_bad("alice", "SSL/gencsr", &[&[("host", "other.example")], &subject[1..]].concat());

    let made = c.good("generatessl", &[("domains", "alice.example")])["data"].clone();
    let (key, crt) = (made["key"].as_str().unwrap(), made["cert"].as_str().unwrap());
    c.api2_good("alice", "SSL/uploadkey", &[("host", "second.example"), ("key", key)]);
    assert_eq!(c.api2_good("alice", "SSL/uploadcrt", &[("crt", crt)])[0]["output"], "alice.example");
    c.accept("SSL/installssl", "");
    c.api2_good("alice", "SSL/installssl", &[DOMAIN, ("crt", crt), ("key", key)]);
    c.api2_bad("bob", "SSL/installssl", &[DOMAIN, ("crt", crt), ("key", key)]);
    c.api2_good("alice", "SSL/gencrt", &subject);
    c.api2_bad("alice", "SSL/gencrt", &[&[("host", "other.example")], &subject[1..]].concat());
    let row = c.api2_good("alice", "SSL/listcrts", &[])[0].clone();
    assert!(row["expiredate"].as_str().unwrap().ends_with(" GMT") && row["ssltxt"].is_string(), "{row}");
    // The server does not know who signed it.
    c.api2_bad("alice", "SSL/fetchcabundle", &[("crt", crt)]);
    let pair = (crt.to_owned(), key.to_owned());
    c.broker.0.with_system(|s| s.setup.certificates = vec![(panelkeel_proto::setup::Daemon::Panel, pair)]);
    // A field of the newer function, which does no harm.
    c.accept("SSL/getcnname", "is_currently_valid");
    c.api2_good("alice", "SSL/getcnname", &[DOMAIN, ("service", "dav")]);
    c.api2_bad("alice", "SSL/getcnname", &[("domain", "bob.example"), ("service", "dav")]);
    for f in ["SSL/fetchinfo", "SSLInfo/fetchinfo"] {
        assert_eq!(c.api2_good("alice", f, &[DOMAIN])[0]["user"], "alice");
        assert!(c.api2_good("alice", f, &[("crtdata", crt)])[0]["key"].as_str().unwrap().starts_with("-----BEGIN"));
        c.api2_bad("alice", f, &[]);
        c.api2_bad("bob", f, &[DOMAIN]);
    }
    assert!(count(&c.api2_good("alice", "SSL/listkeys", &[])) >= 2);
    assert_eq!(c.api2_good("alice", "SSL/listcsrs", &[])[0]["host"], "alice.example");
    let kinds = c.api2_good("alice", "SSL/listsslitems", &[]);
    for kind in ["key", "csr", "crt"] {
        assert!(kinds.as_array().unwrap().iter().any(|i| i["type"] == kind), "{kinds}");
    }
}

fn account(c: &mut Client) {
    for f in ["CustInfo/contactemails", "CustInfo/displaycontactinfo"] {
        assert_eq!(c.api2_good("alice", f, &[])[0]["name"], "email");
    }
    c.api2_bad("alice", "CustInfo/contactemails", &[("username", "bob")]);
    c.api2_bad("alice", "Resellers/get_sub_accounts", &[]);
    c.good("setupreseller", &[("user", "alice"), ("makeowner", "1")]);
    let mine = json!([{ "domain": "alice.example", "user": "alice", "select": "1" }]);
    assert_eq!(c.api2_good("alice", "Resellers/get_sub_accounts", &[]), mine);
    let new = [("user", "alice"), ("oldpass", "correct-horse"), ("newpass", "battery-staple-9")];
    c.api2_bad("alice", "Passwd/change_password", &[("user", "bob"), new[1], new[2]]);
    c.api2_good("alice", "Passwd/change_password", &new);
    c.api2_bad("alice", "Passwd/change_password", &new);
}

fn visitors(c: &mut Client) {
    let now = chrono::Local::now().format("%d/%b/%Y:%H:%M:%S %z");
    let line = format!("203.0.113.9 - - [{now}] \"GET /a HTTP/1.1\" 200 10 \"-\" \"Mozilla\"\n");
    c.system(|s| s.stats.logs = [("alice.example".to_owned(), line)].into());
    c.broker.0.count_visits();
    c.broker.0.count_visits();
    // The example has the names of its own protocol and domain as fields.
    c.accept("Stats/getmonthlybandwidth", ".bw");
    c.accept("Stats/getmonthlydomainbandwidth", ".bw");
    assert_eq!(c.api2_good("alice", "Stats/getmonthlybandwidth", &[])[0]["bw"], json!({ "http": 10 }));
    assert_eq!(c.api2_good("alice", "Stats/getmonthlydomainbandwidth", &[])[0]["bw"]["alice.example"], 10);
    assert_eq!(c.api2_good("alice", "Stats/getthismonthsbwusage", &[]), json!([{ "bw": "alice.example:10" }]));
    let hit = c.api2_good("alice", "Stats/lastapachehits", &[DOMAIN])[0].clone();
    assert_eq!((&hit["method"], &hit["url"], &hit["status"]), (&json!("GET"), &json!("/a"), &json!("200")));
    c.api2_bad("alice", "Stats/lastapachehits", &[("domain", "bob.example")]);
    assert_eq!(c.api2_good("alice", "Stats/listlastvisitors", &[])[0]["domain"], "alice.example");
    for f in ["listanalog", "listawstats", "listwebalizer"] {
        assert_eq!(c.api2_good("alice", &format!("Stats/{f}"), &[]), json!([]));
    }
    let row = c.api2_good("alice", "Stats/lastvisitors", &[DOMAIN])[0].clone();
    assert_eq!((&row["ip"], &row["size"], &row["line"]), (&json!("203.0.113.9"), &json!("10"), &json!(1)));
}

fn home(c: &Client) -> std::path::PathBuf {
    let mut home = std::path::PathBuf::new();
    c.system(|s| home = s.files.0.home("alice", "/home/alice").root);
    home
}

fn mail_tools(c: &mut Client) {
    let home = home(c);
    std::fs::create_dir_all(home.join("mail/alice.example/info/cur")).unwrap();
    let boxes = c.api2_good("alice", "Email/browseboxes", &[]);
    assert_eq!((&boxes[0]["file"], &boxes[0]["type"]), (&json!("alice.example"), &json!("dir")));
    let info = ("account", "info@alice.example");
    assert_eq!(c.api2_good("alice", "Email/browseboxes", &[info])[0]["file"], "cur");
    c.api2_bad("alice", "Email/browseboxes", &[("dir", "../..")]);
    let place = json!([{ "absdir": "/home/alice/mail/alice.example/info" }]);
    assert_eq!(c.api2_good("alice", "Email/getabsbrowsedir", &[info]), place);
    c.api2_bad("alice", "Email/getabsbrowsedir", &[("account", "x@bob.example")]);

    for f in ["filteractions", "filterrules", "listfilterbackups", "listpopswithimage", "list_system_filter_info"] {
        c.api2_good("alice", &format!("Email/{f}"), &[]);
    }
    c.api2_good("alice", "Email/listaliasbackups", &[]);
    c.api2_good("alice", "Email/get_archiving_types", &[]);
    let keep = [("domains", "alice.example"), ("incoming", "14"), ("outgoing", "7")];
    let rows = c.api2_good("alice", "Email/set_archiving_configuration", &keep);
    assert_eq!((&rows[0]["direction"], &rows[0]["retention_period"]), (&json!("incoming"), &json!(14)));
    c.api2_bad("alice", "Email/set_archiving_configuration", &[]);
    let now = c.api2_good("alice", "Email/get_archiving_configuration", &[DOMAIN]);
    assert_eq!(now[0]["archive_incoming_retain_days"], "14");
    let one = c.api2_good("alice", "Email/get_archiving_default_configuration", &[DOMAIN]);
    assert_eq!(one[1], json!({ "direction": "outgoing", "enabled": 1, "retention_period": "7" }));
    c.api2_bad("alice", "Email/get_archiving_default_configuration", &[("domain", "bob.example")]);
    c.api2_good("alice", "Email/set_archiving_default_configuration", &[("incoming", "30")]);
    let all = c.api2_good("alice", "Email/get_archiving_default_configuration", &[]);
    assert_eq!((&all[0]["enabled"], &all[1]["enabled"]), (&json!(1), &json!(0)));
}

fn mail_lists(c: &mut Client) {
    let list = ("list", "news@alice.example");
    c.uapi("alice", "PanelKeelLists/create_list", &[list]);
    assert_eq!(c.api2_good("alice", "Email/listlists", &[])[0]["list"], "news@alice.example");
    assert_eq!(count(&c.api2_good("alice", "Email/listlists", &[("regex", "^x")])), 0);
    let owns = |c: &mut Client, who| {
        c.api2_good("alice", "Email/has_delegated_mailman_lists", &[("delegate", who)])[0]
            ["has_delegated_mailman_lists"]
            .clone()
    };
    c.uapi("alice", "Email/add_pop", &[("email", "ann"), ("password", "12345luggage")]);
    assert_eq!(owns(c, "ann@alice.example"), "0");
    c.uapi("alice", "Email/add_mailman_delegates", &[list, ("delegates", "ann@alice.example")]);
    assert_eq!(owns(c, "Ann@alice.example"), "1");
    assert_eq!(owns(c, "nn@alice.example"), "0", "a part of an address is not the address");
    c.uapi("alice", "Email/delete_pop", &[("email", "ann")]);
}

fn deliveries(c: &mut Client) {
    // Later than the account, and at most now.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S +0000");
    let id = "1xgVS5-000000001hY-2ATk";
    c.system(|s| {
        s.delivery.log = format!(
            "{now} {id} <= x@out.example H=out.example [192.0.2.7] P=esmtp S=300 for info@alice.example\n\
             {now} {id} ** info@alice.example: Unknown address\n"
        );
        let refused = "no@alice.example is undeliverable: Unknown address\n";
        s.delivery.routes.insert("no@alice.example".into(), refused.into());
    });
    let failed = c.api2_good("alice", "EmailTrack/search", &[]);
    assert_eq!((count(&failed), &failed[0]["type"]), (1, &json!("failure")));
    assert_eq!(count(&c.api2_good("bob", "EmailTrack/search", &[("success", "1"), ("defer", "1")])), 0);
    c.api2_good("alice", "EmailTrack/stats", &[]);
    // The example has the names of its own addresses as fields.
    c.accept("EmailTrack/trace", ".route");
    let way = c.api2_good("alice", "EmailTrack/trace", &[("address", "no@alice.example")]);
    assert_eq!(way[0]["route"]["no@alice.example"], json!([{ "result": "Unknown address", "router": "refuse" }]));
    c.api2_bad("alice", "EmailTrack/trace", &[]);
}

fn files(c: &mut Client) {
    let home = home(c);
    std::fs::create_dir_all(home.join("public_html/pictures")).unwrap();
    std::fs::create_dir_all(home.join("empty")).unwrap();
    std::fs::write(home.join("public_html/plain.txt"), "plain").unwrap();
    assert_eq!(c.api2_good("alice", "DiskUsage/fetchdiskusage", &[])[0]["name"], "/home/alice");
    // The older example leaves the mailboxes out.
    c.accept("DiskUsage/fetchdiskusagewithextras", ".mailaccounts: not documented");
    c.api2_good("alice", "DiskUsage/fetchdiskusagewithextras", &[]);
    for f in ["DiskUsage/buildcache", "DiskUsage/clearcache"] {
        assert!(c.api2_good("alice", f, &[])[0]["statusmsg"].as_str().unwrap().contains("Nothing was done"));
    }
    let text = ("file", "public_html/plain.txt");
    assert!(count(&c.api2_good("alice", "Encoding/get_encodings", &[])) > 10);
    assert_eq!(c.api2_good("alice", "Encoding/guess_file", &[text])[0]["encoding"], "us-ascii");
    c.api2_good("alice", "Encoding/guess_file_opts", &[text]);
    c.api2_bad("alice", "Encoding/guess_file", &[("file", "../bob/x")]);
    assert_eq!(c.api2_good("alice", "FSTest/dirisempty", &[("dir", "empty")]), json!([1]));
    assert_eq!(c.api2_good("alice", "FSTest/dirisempty", &[("dir", "public_html")]), json!([]));
    c.api2_bad("alice", "FSTest/dirisempty", &[("dir", "empty"), ("regex_ext", "txt")]);
    for f in ["HttpUtils/getdirindices", "UserHttpUtils/getdirindices"] {
        assert_eq!(c.api2_good("alice", f, &[])[0], json!({ "index": "index.php" }));
    }

    c.uapi("alice", "Mime/add_mime", &[("extension", "foo"), ("type", "application/x-foo")]);
    let own = c.api2_good("alice", "Mime/listmime", &[("system", "no")]);
    assert_eq!(own, json!([{ "ext": ".foo", "extension": ".foo", "origin": "user", "type": "application/x-foo" }]));
    assert_eq!(count(&c.api2_good("alice", "Mime/listmime", &[("system", "no"), ("user", "no")])), 0);
    c.api2_bad("alice", "Mime/listmime", &[("system", "maybe")]);
    assert_eq!(c.api2_good("alice", "Mime/listhandlers", &[])[0]["origin"], "system");
    c.api2_good("alice", "Mime/list_hotlinks", &[]);
    c.api2_good("alice", "Mime/redirecturlname", &[("url", "https://elsewhere.example/")]);

    c.api2_good("alice", "NVData/set", &[("names", "a|b"), ("a", "1"), ("b", "x\"y")]);
    c.api2_bad("alice", "NVData/set", &[("names", "a|z"), ("a", "2")]);
    assert_eq!(c.api2_good("alice", "NVData/setall", &[("tea", "hot")]), json!([{ "set": "tea" }]));
    let kept = json!([
        { "name": "a", "value": "1" }, { "name": "b", "value": "x\"y" }, { "name": "tea", "value": "hot" },
        { "name": "none", "value": null },
    ]);
    assert_eq!(c.api2_good("alice", "NVData/get", &[("names", "a|b|tea|none")]), kept);
    c.api2_bad("alice", "NVData/get", &[("names", "../x")]);
    c.api2_bad("alice", "NVData/setall", &[]);
}

fn facts(c: &mut Client) {
    assert_eq!(c.api2_good("alice", "Contactus/isenabled", &[]), json!([{ "enabled": 0 }]));
    c.api2_good("alice", "DBmap/version", &[]);
    assert_eq!(c.api2_good("alice", "MysqlFE/has_mycnf_for_cpuser", &[])[0]["has_mycnf_for_cpuser"], 0);
    c.uapi("alice", "BlockIP/add_ip", &[("ip", "192.0.2.4/30")]);
    let net = json!([{ "ip": "192.0.2.4/30", "range": "192.0.2.4/30", "start": "192.0.2.4", "end": "192.0.2.7" }]);
    assert_eq!(c.api2_good("alice", "DenyIp/listdenyips", &[]), net);
    let known = |c: &Client, name: &str, addresses: &[&str]| {
        let addresses = addresses.iter().map(|a| a.parse().unwrap()).collect();
        let found = panelkeel_proto::watch::Looked { addresses, ..Default::default() };
        c.system(|s| drop(s.server.now.lock().unwrap().looked.insert(name.into(), found)));
    };
    known(c, "alice.example", &["2001:db8::7", "192.0.2.7"]);
    known(c, "third.example", &[]);
    assert_eq!(c.api2_good("alice", "DnsLookup/name2ip", &[DOMAIN])[0]["ip"], "192.0.2.7");
    let none = c.api2_good("alice", "DnsLookup/name2ip", &[("domain", "third.example")])[0].clone();
    assert_eq!((&none["status"], &none["ip"]), (&json!(0), &Value::Null));
    c.uapi(
        "alice",
        "GPG/generate_key",
        &[("name", "Alice"), ("email", "alice@alice.example"), ("passphrase", "long and secret")],
    );
    for (list, number) in [("listgpgkeys", "number_of_public_keys"), ("listsecretgpgkeys", "number_of_private_keys")] {
        let keys = c.api2_good("alice", &format!("Gpg/{list}"), &[]);
        assert_eq!(c.api2_good("alice", &format!("Gpg/{number}"), &[]), json!([{ "count": count(&keys) }]));
        let key = &keys[0];
        assert!(key["key"].as_str().unwrap().contains(key["email"].as_str().unwrap()), "{key}");
    }

    assert_eq!(c.api2_good("alice", "Locale/get_encoding", &[]), json!([{ "encoding": "utf-8" }]));
    assert_eq!(c.api2_good("alice", "Locale/get_html_dir_attr", &[]), json!([{ "dir": "ltr" }]));
    for (f, pairs) in
        [("get_locale_name", &[("locale", "en")][..]), ("get_locale_name", &[]), ("get_user_locale_name", &[])]
    {
        assert_eq!(c.api2_good("alice", &format!("Locale/{f}"), pairs), json!([{ "name": "English" }]));
    }
    c.api2_bad("alice", "Locale/get_locale_name", &[("locale", "tlh")]);
    assert_eq!(c.api2_good("alice", "Locale/get_user_locale", &[]), json!([{ "locale": "en" }]));
    // The table says a number, and the example is this text.
    c.accept("Locale/numf", ".numf");
    assert_eq!(c.api2_good("alice", "Locale/numf", &[("number", "1234")]), json!([{ "numf": "1,234" }]));
    c.api2_bad("alice", "Locale/numf", &[("number", "many")]);
    c.api2_good("alice", "SetLang/setlocale", &[("locale", "en")]);
    c.api2_bad("alice", "SetLang/setlocale", &[("locale", "tlh")]);
    c.api2_good("alice", "News/does_news_exist", &[]);
    assert_eq!(c.api2_good("alice", "News/does_news_type_exist", &[("type", "local")]), json!([0]));
    assert_eq!(c.api2_good("alice", "News/get_news", &[("type", "global")]), json!([]));

    assert_eq!(count(&c.api2_good("alice", "PasswdStrength/appstrengths", &[])), 11);
    let points = c.api2_good("alice", "PasswdStrength/get_password_strength", &[("password", "a")])[0].clone();
    assert!(points["strength"].as_u64().unwrap() < 20, "{points}");
    c.api2_good("alice", "PasswdStrength/get_required_strength", &[("app", "mysql")]);
    c.api2_bad("alice", "PasswdStrength/get_required_strength", &[("app", "door")]);
    let one = c.api2_good("alice", "Rand/getranddata", &[("length", "300")])[0]["random"].clone();
    assert_eq!(one.as_str().unwrap().len(), 300);
    assert_ne!(c.api2_good("alice", "Rand/getranddata", &[("length", "300")])[0]["random"], one);
    c.api2_bad("alice", "Rand/getranddata", &[("length", "0")]);
    assert_eq!(c.api2_good("alice", "Themes/get_available_themes", &[]), json!(["jupiter"]));
    c.api2_good("alice", "WebmailApps/listwebmailapps", &[]);
    // Rows as in UAPI, which has more fields than the older example.
    c.accept("StatsBar/stat", "fits none");
    let bar = c.api2_good("alice", "StatsBar/stat", &[("display", "subdomains|hostname")]);
    assert_eq!((count(&bar), &bar[1]["id"]), (2, &json!("hostname")));

    let all = c.api2_good("alice", "PHPINI/getalloptions", &[])[0]["dirlist"].clone();
    assert!(all.as_array().unwrap().iter().any(|o| o["directive"] == "memory_limit"));
    let one = c.api2_good("alice", "PHPINI/getoptions", &[("dirlist", "memory_limit")]);
    assert_eq!(one[0]["directive"], "memory_limit");
    let some = c.api2("alice", "PHPINI/getoptions", &[("dirlist", "memory_limit|engine"), ("getnull", "1")]);
    assert_eq!((count(&some["data"]), &some["data"][1]["dirvalue"]), (2, &Value::Null));
    assert!(some["event"]["reason"].as_str().unwrap().contains("engine"), "{some}");
}

fn choices(c: &mut Client) {
    let on = [("notify_account_login", "1"), ("notify_password_change", "0"), ("email", "")];
    let saved = c.api2_good("alice", "CustInfo/savecontactinfo", &on);
    assert_eq!((count(&saved), &saved[0]["display_value"]), (2, &json!("On")));
    let prefs = c.api2_good("alice", "CustInfo/contactprefs", &[]);
    let one = |name: &str| prefs.as_array().unwrap().iter().find(|p| p["name"] == name).unwrap().clone();
    assert_eq!(
        (&one("notify_account_login")["value"], &one("notify_password_change")["enabled"]),
        (&json!("1"), &json!(0))
    );
    assert!(c.api2_bad("alice", "CustInfo/savecontactinfo", &[("email", "me@else.example")]).contains("password"));
    c.api2_bad("alice", "CustInfo/savecontactinfo", &[("notify_account_login", "2")]);
    c.api2_bad("alice", "CustInfo/savecontactinfo", &[("username", "bob"), on[0]]);
    let digest = [("user", "alice"), ("password", "battery-staple-9"), ("enabledigest", "1")];
    c.api2_good("alice", "Passwd/set_digest_auth", &digest);
    c.api2_bad("alice", "Passwd/set_digest_auth", &[digest[0], ("password", "wrong"), digest[2]]);
    c.api2_bad("alice", "Passwd/set_digest_auth", &[("user", "bob"), digest[1], digest[2]]);
}

#[test]
fn every_function_answers_as_in_its_example() {
    let mut c = client();
    let c = &mut c;
    for part in [domains, mailboxes, forwarders_and_answers, filters, exchangers_and_senders, zones] {
        part(c);
    }
    for part in [mysql, postgresql, certificates, account, visitors, mail_tools, mail_lists, deliveries] {
        part(c);
    }
    for part in [files, facts, choices, remove_domains] {
        part(c);
    }
    assert!(c.api2_bad("alice", "Email/clearpopcache", &[]).contains("not available"));
    // Tried in the tests of their parts.
    let elsewhere = |n: &String| {
        ["Backups/", "BoxTrapper/", "Cron/", "Fileman/", "Ftp/", "Htaccess/", "SSH/", "WebDisk/"]
            .iter()
            .any(|m| n.starts_with(m))
    };
    // The other spelling of a function that was checked, and one that ssl.rs tries.
    let other = |n: &String| n == "DomainLookup/countbasedomains" || n == "SSL/fetchcabundle";
    let names: Vec<String> = api2::functions().filter(|n| !elsewhere(n) && !other(n)).collect();
    c.assert_all_checked(names.iter().map(String::as_str));
}
