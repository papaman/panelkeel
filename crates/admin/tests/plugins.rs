//! Plugins, against the published shapes. Their pages are tested by tests/plugins.sh.

use base64::{Engine, engine::general_purpose::STANDARD};
use panelkeel_proto::Op as AnyOp;
use panelkeel_proto::plugins::{Group, Item, Link, Op};
use panelkeel_testing::Client;
use serde_json::json;

#[test]
fn plugins_can_be_listed_and_removed() {
    let mut c = Client::new();
    let group = Item::Group(Group { id: "shop".into(), name: "Shop".into(), order: 1 });
    let link = Item::Link(Link {
        id: "cart".into(),
        name: "Cart".into(),
        order: 1,
        group: "shop".into(),
        uri: "shop/index.live.php".into(),
        target: None,
        description: "Cart".into(),
        feature: "cart".into(),
        listed: true,
        icon: None,
    });
    c.op(AnyOp::Plugins(Op::Install { theme: "jupiter".into(), items: vec![group, link] }));
    let list = c.good("panelkeel_list_plugins", &[]);
    assert_eq!(list["data"]["links"][0]["group"], "shop");
    c.bad("panelkeel_remove_plugin", &[("id", "shop"), ("type", "other")]);
    c.bad("panelkeel_remove_plugin", &[("id", "shop"), ("type", "link")]);
    c.good("panelkeel_remove_plugin", &[("id", "cart"), ("type", "link")]);
    c.good("panelkeel_remove_plugin", &[("id", "shop"), ("type", "group")]);
    assert_eq!(c.good("panelkeel_list_plugins", &[])["data"]["groups"].as_array().unwrap().len(), 0);
    c.good("panelkeel_make_plugin_file", &[("name", "own"), ("links", &plugin_link("own", SVG))]);
    // Undocumented: what the file does not set is left out. These two are not kept.
    for field in ["group", "upgradecall"] {
        c.accept("get_appconfig_application_list", &format!(".{field}: missing"));
    }
    let text = "service=whostmgr\nurl=/cgi/shop.cgi\nacls=any\nentryurl=cgi/shop.cgi\ndisplayname=Shop\n\
        features=shop\nicon=shop.png\nphpConfig=shop\ntarget=_self\nuser=root\n";
    c.op(AnyOp::Plugins(Op::Register { file: "shop".into(), text: text.into() }));
    let list = c.good("get_appconfig_application_list", &[]);
    assert_eq!(list["data"]["whostmgr"][0]["name"], "shop");
    c.good("panelkeel_unregister_application", &[("name", "shop")]);
    c.bad("panelkeel_unregister_application", &[("name", "there is none")]);
    c.assert_all_checked(panelkeel_admin::plugins::FUNCTIONS.iter().map(|(n, _)| *n));
}

/// `<svg xmlns="http://www.w3.org/2000/svg"/>`
const SVG: &str = "PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciLz4=";

fn plugin_link(id: &str, icon: &str) -> String {
    let link = json!({ "id": id, "name": "Cart", "group": "shop", "order": 1, "uri": "shop/index.live.php",
        "listed": true, "icon": icon });
    json!([link]).to_string()
}

#[test]
fn the_file_of_a_plugin_is_what_the_installer_reads() {
    let mut c = Client::new();
    let groups = r#"[{"id":"shop","name":"Shop","order":5}]"#;
    let make = "panelkeel_make_plugin_file";
    let answer = c.own(make, &[("name", "shop"), ("groups", groups), ("links", &plugin_link("cart", SVG))]);
    assert_eq!((&answer["file"], &answer["replaces"]), (&json!("shop.tar.gz"), &json!([])));
    let packed = STANDARD.decode(answer["content"].as_str().unwrap()).unwrap();
    let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&packed[..]));
    let mut files = std::collections::BTreeMap::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        let mut text = String::new();
        std::io::Read::read_to_string(&mut entry, &mut text).unwrap();
        files.insert(entry.path().unwrap().display().to_string(), text);
    }
    assert_eq!(files.keys().collect::<Vec<_>>(), ["shop/cart.svg", "shop/install.json"]);
    let list: serde_json::Value = serde_json::from_str(&files["shop/install.json"]).unwrap();
    assert_eq!((&list[0]["type"], &list[1]["group_id"]), (&json!("group"), &json!("shop")));

    let there = Item::Group(Group { id: "shop".into(), name: "Shop".into(), order: 1 });
    c.op(AnyOp::Plugins(Op::Install { theme: "jupiter".into(), items: vec![there] }));
    let answer = c.own(make, &[("name", "shop"), ("groups", groups), ("links", &plugin_link("cart", SVG))]);
    assert_eq!(answer["replaces"], json!(["shop"]));
    for (name, links) in [
        ("../shop", plugin_link("cart", SVG)),
        ("Shop", plugin_link("cart", SVG)),
        ("shop", "[]".into()),
        ("shop", plugin_link("../cart", SVG)),
        ("shop", plugin_link("cart", "AAAA")),
        ("shop", plugin_link("cart", &STANDARD.encode(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x10\0\0\0\x10"))),
    ] {
        c.bad(make, &[("name", name), ("links", &links)]);
    }
}
