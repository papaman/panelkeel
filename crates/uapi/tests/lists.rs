//! `PanelKeelLists`, against our own shapes.

use panelkeel_proto::lists::{Applicant, Member, Post, Role};
use panelkeel_testing::Client;
use panelkeel_uapi::lists::LISTS;
use serde_json::{Value, json};

const LIST: (&str, &str) = ("list", "news@alice.example");

#[test]
fn everything() {
    let mut c = Client::new();
    c.good("createacct", &[("username", "alice"), ("domain", "alice.example")]);
    c.good("createacct", &[("username", "bob"), ("domain", "bob.example")]);
    let c = &mut c;
    let run = |c: &mut Client, f: &str, more: &[(&str, &str)]| {
        c.uapi_good("alice", &format!("PanelKeelLists/{f}"), &[&[LIST], more].concat())
    };
    let bad = |c: &mut Client, f: &str, more: &[(&str, &str)]| {
        c.uapi_bad("alice", &format!("PanelKeelLists/{f}"), &[&[LIST], more].concat())
    };

    bad(c, "create_list", &[("joins", "anybody")]);
    run(c, "create_list", &[("title", "Our news"), ("others_posts", "discard"), ("subject_prefix", "[News]")]);
    run(c, "change_list", &[("description", "What is new"), ("largest_post", "500"), ("reply_to_list", "1")]);
    let all = c.uapi_good("alice", "PanelKeelLists/list_lists", &[]);
    let settings = &all[0]["settings"];
    assert_eq!(settings["title"], "Our news");
    assert_eq!(settings["description"], "What is new");
    assert_eq!(settings["subject_prefix"], "[News]");
    assert_eq!((&settings["others_posts"], &settings["largest_post"]), (&json!("discard"), &json!(500)));
    run(c, "change_list", &[("subject_prefix", "")]);
    assert_eq!(c.uapi_good("alice", "PanelKeelLists/list_lists", &[])[0]["settings"]["subject_prefix"], "");

    let (ann, joe) = (("address", "ann@a.example"), ("address", "joe@a.example"));
    bad(c, "add_members", &[ann]);
    let refused =
        run(c, "add_members", &[ann, ("address-1", "nobody"), ("address-2", "joe@a.example"), ("how", "silent")]);
    assert_eq!(refused["refused"][0]["address"], "nobody");
    assert_eq!(run(c, "list_members", &[("search", "ann")])["total"], 1);
    assert_eq!(run(c, "list_members", &[("page", "2"), ("count", "1")])["members"][0]["address"], "joe@a.example");
    assert_eq!(run(c, "list_members", &[("role", "owner")])["total"], 1);
    run(c, "add_members", &[ann, ("role", "owner")]);

    c.system(|s| {
        let mut all = s.lists.0.lock().unwrap();
        let list = all.lists.get_mut(LIST.1).unwrap();
        let stop = |p: &mut (Role, Member)| p.1.stopped = p.1.address == "joe@a.example";
        list.people.iter_mut().for_each(stop);
        let (sender, subject) = ("x@a.example".into(), "Hello".into());
        list.waiting.push(Post { id: 7, sender, subject, reason: "Not a member".into(), at: 1, text: "Hi".into() });
        list.applicants.push(Applicant { token: "abc".into(), address: "y@a.example".into(), at: 1 });
    });
    let member = |c: &mut Client| -> Value { run(c, "list_members", &[("search", "joe")])["members"][0].clone() };
    assert_eq!(member(c)["stopped"], 1);
    bad(c, "set_member", &[joe]);
    run(c, "set_member", &[joe, ("resume", "1")]);
    run(c, "set_member", &[joe, ("posts", "hold")]);
    assert_eq!(member(c), json!({ "address": "joe@a.example", "posts": "hold", "stopped": 0 }));
    run(c, "set_member", &[joe, ("posts", "default")]);
    assert_eq!(member(c)["posts"], Value::Null);
    run(c, "remove_member", &[joe]);
    bad(c, "remove_member", &[joe]);

    assert_eq!(run(c, "list_waiting", &[])["posts"][0]["id"], 7);
    bad(c, "decide_post", &[("id", "8"), ("decision", "accept")]);
    bad(c, "decide_post", &[("id", "7"), ("decision", "maybe")]);
    run(c, "decide_post", &[("id", "7"), ("decision", "accept")]);
    bad(c, "decide_applicant", &[("token", "abd"), ("decision", "accept")]);
    run(c, "decide_applicant", &[("token", "abc"), ("decision", "reject")]);
    assert_eq!(run(c, "list_waiting", &[]), json!({ "total": 0, "posts": [], "applicants": [] }));

    // Without a file that the pretended system would write. tests/lists.sh looks at a real one.
    let made = c.uapi_good("alice", "Email/export_lists", &[]);
    assert_eq!(made["lists"], 1);
    assert!(made["file"].as_str().unwrap().contains("/mailing-lists-"), "{made}");

    c.uapi_bad("bob", "PanelKeelLists/list_members", &[LIST]);
    let names: Vec<String> = LISTS.iter().map(|(n, _)| format!("PanelKeelLists/{n}")).collect();
    c.assert_all_checked(names.iter().map(String::as_str));
}
