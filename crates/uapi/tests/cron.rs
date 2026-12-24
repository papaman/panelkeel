//! API 2 `Cron`, against the documentation's examples.

use panelkeel_testing::Client;
use serde_json::{Value, json};

fn call(c: &Client, function: &str, pairs: &[(&str, &str)]) -> Result<Value, String> {
    let params = panelkeel_api::Params::new(pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())));
    let auth = || panelkeel_proto::Auth::LocalRoot;
    let answer = match panelkeel_uapi::api2::dispatch("Cron", function, "alice", &params, &auth, &c.broker) {
        panelkeel_uapi::Response::Answer(a) => a["cpanelresult"].clone(),
        panelkeel_uapi::Response::AccessDenied => panic!("denied"),
    };
    match answer["event"]["result"] == 1 {
        true => Ok(answer["data"].clone()),
        false => Err(answer["error"].as_str().unwrap().into()),
    }
}

#[test]
fn every_function_answers_as_in_its_example() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    let daily = [("minute", "0"), ("hour", "0"), ("day", "*"), ("month", "*"), ("weekday", "*")];
    let with = |command: &'static str| [&daily[..], &[("command", command)]].concat();
    assert_eq!(call(&c, "listcron", &[]), Ok(json!([{ "count": 1 }])));
    assert_eq!(call(&c, "get_email", &[]), Ok(json!([{ "email": "" }])));

    let added = call(&c, "add_line", &with("echo <1>")).unwrap();
    assert_eq!((&added[0]["statusmsg"], &added[0]["status"]), (&json!("crontab installed"), &json!(1)));
    call(&c, "add_line", &with("ls")).unwrap();
    let email = [("email", "user@example.com")];
    let set = json!([{ "email": "user@example.com", "statusmsg": "crontab installed", "status": 1 }]);
    assert_eq!(call(&c, "set_email", &email), Ok(set));
    assert_eq!(call(&c, "get_email", &[]), Ok(json!([{ "email": "user@example.com" }])));

    let list = call(&c, "listcron", &[]).unwrap();
    assert_eq!(
        list[0],
        json!({
            "hour": "0", "weekday": "*", "count": 1, "month": "*", "command_htmlsafe": "echo &lt;1&gt;",
            "linekey": added[0]["linekey"], "minute": "0", "day": "*", "command": "echo <1>",
        })
    );
    assert_eq!(list[2], json!({ "count": 3 }));
    let lines = call(&c, "fetchcron", &[]).unwrap();
    let first = json!({
        "linekey": lines[0]["linekey"], "value": "user@example.com", "type": "variable", "line": 1, "key": "MAILTO",
    });
    assert_eq!(lines[0], first);
    assert_eq!((&lines[2]["line"], &lines[2]["commandnumber"]), (&json!(3), &json!(2)));

    let second = [&with("pwd")[..], &[("commandlinenumber", "2")]].concat();
    call(&c, "edit_line", &second).unwrap();
    let key = added[0]["linekey"].as_str().unwrap();
    call(&c, "edit_line", &[&with("date")[..], &[("linekey", key)]].concat()).unwrap();
    assert!(call(&c, "edit_line", &[&with("date")[..], &[("linekey", key)]].concat()).is_err());
    assert!(call(&c, "edit_line", &with("date")).is_err());
    let text = |c: &Client| {
        let mut text = String::new();
        c.system(|s| text = String::from_utf8(s.cron.0["alice"].clone()).unwrap());
        text
    };
    assert_eq!(text(&c), "MAILTO=\"user@example.com\"\n0 0 * * * date\n0 0 * * * pwd\n");

    // Line 1 is no job, and nothing else goes in its place.
    assert!(call(&c, "remove_line", &[("line", "1")]).is_err());
    let removed = json!([{ "statusmsg": "crontab installed", "status": 1 }]);
    assert_eq!(call(&c, "remove_line", &[("line", "2")]), Ok(removed));
    call(&c, "set_email", &[("email", "")]).unwrap();
    assert_eq!(text(&c), "MAILTO=\"\"\n0 0 * * * pwd\n");

    assert!(call(&c, "add_line", &daily).is_err());
    assert!(call(&c, "add_line", &with("a\n* * * * * b")).is_err());
    assert!(call(&c, "set_email", &[("email", "a@b.example\"\nSHELL=/x")]).is_err());
    assert!(call(&c, "set_email", &[]).is_err());

    c.system(|s| drop(s.cron.0.insert("alice".into(), b"# \xe9\n".to_vec())));
    assert!(call(&c, "add_line", &with("ls")).unwrap_err().contains("UTF-8"));
    c.good("removeacct", &[("username", "alice")]);
    c.system(|s| assert!(s.cron.0.is_empty()));
}
