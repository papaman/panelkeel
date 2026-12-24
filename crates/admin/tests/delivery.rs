//! What became of messages, against the published shapes.

use panelkeel_admin::delivery::FUNCTIONS;
use panelkeel_testing::Client;
use serde_json::json;

const LOG: &str = "1xgVS4-000000001hY-2ATk <= info@alice.example H=(pc) [192.0.2.8] P=esmtpsa A=plain:info@alice.example S=100 for a@far.example b@far.example
1xgVS4-000000001hY-2ATk => a@far.example R=elsewhere T=remote_smtp H=mx.far.example [192.0.2.9] C=\"250 ok\"
1xgVS4-000000001hY-2ATk == b@far.example R=elsewhere T=remote_smtp defer (-44) H=mx.far.example [192.0.2.9]: 451 later
1xgVS5-000000001hY-2ATk spam_score=57
1xgVS5-000000001hY-2ATk <= x@out.example H=out.example [192.0.2.7] P=esmtp S=300 for info@alice.example
1xgVS5-000000001hY-2ATk => info <info@alice.example> R=mailbox T=mailbox C=\"250 <info@alice.example> Saved\"
1xgVS5-000000001hY-2ATk Completed QT=1s";

fn client() -> Client {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    // Later than the account, and at most now.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let now = chrono::Utc::now().format("%Y-%m-%d %H:%M:%S +0000");
    let log = LOG.lines().map(|l| format!("{now} {l}\n")).collect();
    c.system(|s| {
        s.delivery.log = log;
        s.delivery.routes.insert(
            "fw@alice.example".into(),
            "a@far.example\n    <-- fw@alice.example\n  router = elsewhere, transport = remote_smtp\n  host mx [192.0.2.9] MX=5\n".into(),
        );
    });
    c
}

#[test]
fn everything_matches_the_documentation() {
    let mut c = client();
    let all = c.good("emailtrack_search", &[])["data"]["records"].clone();
    assert_eq!(all.as_array().unwrap().len(), 3);
    let mail = all.as_array().unwrap().iter().find(|d| d["size"] == 300).unwrap();
    assert_eq!(
        (&mail["spamscore"], &mail["deliveryuser"], &mail["deliverydomain"], &mail["domain"], &mail["type"]),
        (&json!(5), &json!("alice"), &json!("alice.example"), &json!("out.example"), &json!("success"))
    );
    let count = |c: &mut Client, function: &str, with: &[(&str, &str)]| {
        c.good(function, with)["data"]["records"].as_array().unwrap().len()
    };
    assert_eq!(count(&mut c, "emailtrack_search", &[("defer", "1")]), 1);
    assert_eq!(count(&mut c, "emailtrack_search", &[("success", "1"), ("max_results_by_type", "1")]), 1);
    assert_eq!(count(&mut c, "emailtrack_search", &[("deliverytype", "remote")]), 2);
    let filter = ("api.filter.a.field", "senderauth");
    let filter = [("api.filter.enable", "1"), filter, ("api.filter.a.arg0", "plain")];
    assert_eq!(count(&mut c, "emailtrack_search", &filter), 2);
    c.bad("emailtrack_search", &[("deliverytype", "x")]);
    c.bad("emailtrack_search", &[("success", "x")]);
    c.bad("emailtrack_search", &[("max_results_by_type", "x")]);
    assert_eq!(count(&mut c, "panelkeel_mail_deliveries", &[("recipient", "B@"), ("starttime", "1")]), 1);

    let one = |c: &mut Client, with: &[(&str, &str)]| c.good("emailtrack_stats", with)["data"]["records"][0].clone();
    let expected = json!({ "DEFERCOUNT": 1, "DEFERFAILCOUNT": 1, "FAILCOUNT": 0, "INPROGRESSCOUNT": 0, "SENDCOUNT": 1,
        "SUCCESSCOUNT": 1, "TOTALSIZE": 100 });
    assert_eq!(one(&mut c, &[]), expected);
    assert_eq!(one(&mut c, &[("user", "alice"), ("deliverytype", "remote-or-faildefer")]), expected);
    assert_eq!(one(&mut c, &[("endtime", "5")])["SENDCOUNT"], 0);
    // Documented: these leave a field away.
    c.accept("emailtrack_stats", "TOTALSIZE: missing");
    c.accept("emailtrack_stats", "SUCCESSCOUNT: missing");
    let short = one(&mut c, &[("nosize", "1"), ("nosuccess", "1")]);
    assert!(short.get("TOTALSIZE").is_none() && short.get("SUCCESSCOUNT").is_none());
    c.bad("emailtrack_stats", &[("user", "nobody")]);
    c.bad("emailtrack_stats", &[("starttime", "yesterday")]);

    let users = c.good("emailtrack_user_stats", &[])["data"]["records"].clone();
    assert_eq!((&users[0]["USER"], &users[0]["PRIMARY_DOMAIN"]), (&json!("alice"), &json!("alice.example")));
    assert_eq!(count(&mut c, "emailtrack_user_stats", &[("sender", "nobody@")]), 0);

    let period = [("start_time", "1"), ("end_time", "9999999999")];
    let of_alice = [period[0], period[1], ("user", "alice")];
    let numbers = c.good("get_unique_recipient_count_per_sender_for_user", &of_alice);
    assert_eq!(numbers["data"]["payload"], json!([{ "sender": "info@alice.example", "unique_recipient_count": 2 }]));
    let numbers = c.good("get_unique_sender_recipient_count_per_user", &period);
    assert_eq!(numbers["data"]["payload"], json!([{ "user": "alice", "unique_sender_recipient_count": 2 }]));
    c.bad("get_unique_recipient_count_per_sender_for_user", &period);
    c.bad("get_unique_sender_recipient_count_per_user", &[]);

    c.accept("panelkeel_mail_summary", "null is not integer");
    let s = c.good("panelkeel_mail_summary", &[])["data"].clone();
    assert_eq!((&s["messages"], &s["delivered"], &s["deferred"]), (&json!(2), &json!(2), &json!(1)));
    let route = c.good("panelkeel_mail_route", &[("address", "fw@alice.example")])["data"]["route"].clone();
    assert_eq!(
        route["destinations"][0],
        json!({ "address": "a@far.example", "type": "routed", "aliasfile": "/etc/valiases/alice.example",
            "destinations": [{ "type": "remote_delivery", "mx": ["mx [192.0.2.9] MX=5"] }] })
    );
    c.bad("panelkeel_mail_route", &[("address", "-bP")]);
    c.assert_all_checked(FUNCTIONS.iter().map(|(name, _)| *name));
}
