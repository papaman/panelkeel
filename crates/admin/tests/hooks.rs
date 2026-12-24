//! Hooks, against the published shapes. Whether they run is tested in the broker and by tests/hooks.sh.

use panelkeel_proto::hooks::{Hook, Kind, New, Op, Reply};
use panelkeel_proto::{Op as AnyOp, Reply as AnyReply};
use panelkeel_testing::Client;

fn add(c: &Client, event: &str, stage: &str, escalate: bool) -> Hook {
    let new = New {
        category: "Whostmgr".into(),
        event: event.into(),
        stage: stage.into(),
        kind: Kind::Script,
        // A program that is on every machine and belongs to root.
        hook: format!("/bin/sh --{event}-{stage}-{escalate}"),
        check: None,
        rollback: None,
        blocking: true,
        escalate,
        weight: None,
        notes: String::new(),
    };
    match c.op(AnyOp::Hooks(Op::Add(new))) {
        AnyReply::Hooks(Reply::Added { hook, .. }) => hook,
        other => panic!("{other:?}"),
    }
}

#[test]
fn hooks_match_the_documentation() {
    let mut c = Client::new();
    assert_eq!(c.good("list_hooks", &[])["data"]["categories"].as_array().unwrap().len(), 0);
    let first = add(&c, "Accounts::Remove", "post", false);
    let second = add(&c, "Accounts::Remove", "post", true);
    add(&c, "Accounts::Remove", "pre", false);
    add(&c, "Accounts::Create", "pre", false);

    let list = c.good("list_hooks", &[]);
    let events = &list["data"]["categories"][0]["events"];
    assert_eq!([&events[0]["event"], &events[1]["event"]], ["Accounts::Create", "Accounts::Remove"]);
    assert_eq!(events[1]["stage_order"], serde_json::json!(["pre", "post"]));
    let ids = |list: &serde_json::Value| -> Vec<String> {
        let actions = &list["data"]["categories"][0]["events"][1]["stages"][1]["actions"];
        actions.as_array().unwrap().iter().map(|a| a["id"].as_str().unwrap().to_owned()).collect()
    };
    assert_eq!(ids(&list), [first.id.as_str(), &second.id]);

    let order = format!("{},{}", second.id, first.id);
    let answer = c.good("reorder_hooks", &[("ids", &order)]);
    assert_eq!(answer["data"]["hook_order"][0]["id"], second.id);
    let list = c.good("list_hooks", &[]);
    assert_eq!(ids(&list), [second.id.as_str(), &first.id]);
    c.bad("reorder_hooks", &[("ids", ",")]);

    c.good("edit_hook", &[("id", &first.id), ("enabled", "0"), ("notes", "Not now"), ("weight", "50")]);
    let list = c.good("list_hooks", &[]);
    let edited = &list["data"]["categories"][0]["events"][1]["stages"][1]["actions"][0];
    assert_eq!((&edited["id"], &edited["enabled"], &edited["notes"]), (&first.id.into(), &0.into(), &"Not now".into()));
    let reason = c.good("edit_hook", &[("id", &second.id), ("escalateprivs", "1")])["metadata"]["reason"].clone();
    assert!(reason.as_str().unwrap().contains("no effect"));
    // Everybody can write to /tmp, so a program there is not only root's.
    std::fs::copy("/bin/sh", "/tmp/panelkeel-test-hook").unwrap();
    for (key, value) in [("hook", "/tmp/panelkeel-test-hook"), ("check", "/no/such/file"), ("exectype", "module")] {
        c.bad("edit_hook", &[("id", &second.id), (key, value)]);
    }
    std::fs::remove_file("/tmp/panelkeel-test-hook").unwrap();
    c.bad("edit_hook", &[("id", "x"), ("enabled", "0")]);
    c.good("delete_hook", &[("id", &second.id)]);
    c.bad("delete_hook", &[("id", &second.id)]);
    c.assert_all_checked(panelkeel_admin::hooks::FUNCTIONS.iter().map(|(n, _)| *n));
}
