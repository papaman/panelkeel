use super::*;
use crate::Panel;
use crate::store::Store;
use panelkeel_places::here;
use panelkeel_proto::{Auth, Op as AnyOp, Reply as AnyReply, Request};

struct Server(Panel<FakeSystem>, #[allow(dead_code)] tempfile::TempDir);

fn server() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&dir.path().join("state.json"), "192.0.2.1").unwrap();
    Server(Panel::new(store, FakeSystem::default()), dir)
}

impl Server {
    fn ask(&self, op: Op) -> Result<Reply, String> {
        match self.0.handle(Request { auth: Auth::LocalRoot, op: AnyOp::WebServer(op) }, true) {
            Ok(AnyReply::WebServer(r)) => Ok(r),
            Ok(other) => panic!("{other:?}"),
            Err(Failure::Rejected(why)) => Err(why),
            Err(e) => panic!("{e:?}"),
        }
    }

    fn set(&self, values: &[(&str, Option<&str>)]) -> Result<Reply, String> {
        let values = values.iter().map(|(n, v)| (n.to_string(), v.map(str::to_owned))).collect();
        self.ask(Op::Set { values })
    }

    fn file(&self, name: &str) -> String {
        self.0.lock().system.webserver.files.get(name).cloned().unwrap_or_default()
    }

    fn state(&self) -> (BTreeMap<String, String>, Vec<String>, Rotation) {
        let Ok(Reply::State { values, index, rotation }) = self.ask(Op::Show) else { panic!() };
        (values, index, rotation)
    }
}

#[test]
fn typed_settings_become_a_file_and_go_again() {
    let s = server();
    s.set(&[("KeepAlive", Some("Off")), ("SSLProtocol", Some("TLSv1.3")), ("SSLUseStapling", Some("On"))]).unwrap();
    let text = s.file(SETTINGS_FILE);
    for line in ["\nKeepAlive Off\n", "\n    SSLProtocol -all +TLSv1.3\n", "SSLStaplingCache"] {
        assert!(text.contains(line), "{text}");
    }
    assert_eq!(s.0.lock().system.webserver.new_starts, 0);
    // More processes than the web server allows by itself count only after a new start.
    s.set(&[("MaxRequestWorkers", Some("1000"))]).unwrap();
    assert!(s.file(SETTINGS_FILE).contains("ServerLimit 40\nThreadsPerChild 25\nMaxRequestWorkers 1000\n"));
    assert_eq!(s.0.lock().system.webserver.new_starts, 1);
    let names = ["KeepAlive", "SSLProtocol", "SSLUseStapling", "MaxRequestWorkers"];
    s.set(&names.map(|n| (n, None))).unwrap();
    assert!(!s.0.lock().system.webserver.files.contains_key(SETTINGS_FILE));
    assert!(s.state().0.is_empty());
}

#[test]
fn what_does_not_fit_changes_nothing() {
    let s = server();
    for (name, value) in [
        ("KeepAlive", "on"),
        ("KeepAlive", "Off\nInclude /etc/passwd"),
        ("Timeout", "0"),
        ("Timeout", "+5"),
        ("Timeout", "05"),
        ("MaxRequestWorkers", "130"),
        ("SSLCipherSuite", "HIGH\nListen 1"),
        ("SSLCipherSuite", "a b"),
        ("SSLCipherSuite", "NO-SUCH-CIPHER"),
        ("SSLProtocol", "all"),
        ("LogLevel", "trace8"),
        ("ErrorLog", "|/bin/sh"),
        ("RLimitMEM", "1"),
    ] {
        assert!(s.set(&[("LogLevel", Some("info")), (name, Some(value))]).is_err(), "{name} {value}");
    }
    assert!(s.set(&[]).is_err() && s.set(&[("Other", None)]).is_err());
    s.0.lock().system.webserver.fail = true;
    assert!(s.set(&[("LogLevel", Some("info"))]).unwrap_err().contains("nothing was changed"));
    assert!(s.state().0.is_empty() && s.0.lock().system.webserver.files.is_empty());
}

#[test]
fn index_pages_and_rotation() {
    let s = server();
    assert_eq!(s.state().1, INDEX);
    let set = |names: &[&str]| s.ask(Op::SetIndex { names: names.iter().map(|n| n.to_string()).collect() });
    set(&["home.html", "index.php", "home.html"]).unwrap();
    assert_eq!(s.state().1, ["home.html", "index.php"]);
    for bad in ["", "disabled", ".htaccess", "../x", "a b", "a\nb", "/x", "-x", "${x}"] {
        assert!(set(&["index.php", bad]).is_err(), "{bad}");
    }
    assert!(set(&[]).is_err());
    let rotation = Rotation { every: Every::Day, keep: 30, megabytes: Some(200) };
    s.ask(Op::SetRotation { rotation }).unwrap();
    assert_eq!(s.state().2, rotation);
    let text = s.0.lock().system.webserver.rotation.clone();
    assert!(text.contains("    daily\n    maxsize 200M\n    rotate 30\n"), "{text}");
    for bad in [Rotation { keep: 0, ..rotation }, Rotation { megabytes: Some(0), ..rotation }] {
        assert!(s.ask(Op::SetRotation { rotation: bad }).is_err());
    }
    // A new server has the same file from its installation.
    let setup = include_str!("../../../../deploy/setup/10-web.sh")
        .replace("$APACHE_LOGS", here().apache_logs)
        .replace("$APACHE_SERVICE", here().apache_service);
    let body = |t: &str| t[t.find("/var/log/apache2/domlogs/* {").unwrap()..].split("\n}\n").next().unwrap().to_owned();
    assert_eq!(body(&setup), body(&rotation_text(Rotation::default())));
}

#[test]
fn texts_of_the_administrator() {
    let s = server();
    let set = |place, text: &str| s.ask(Op::SetText { place, text: Secret(text.into()) });
    set(Place::PostVirtualhost, "Timeout 10\r\n\r\n").unwrap();
    assert_eq!(s.file("zz-panelkeel-text.conf"), "Timeout 10\n");
    let Ok(Reply::Texts(all)) = s.ask(Op::Texts) else { panic!() };
    assert_eq!((all[&Place::PostVirtualhost].0.as_str(), all[&Place::PreMain].0.as_str()), ("Timeout 10\n", ""));
    for bad in ["Timeout 10 \\", "Timeout 10\\\n\n", "a\0b", "a\u{1b}[0m"] {
        assert!(set(Place::PreMain, bad).is_err(), "{bad:?}");
    }
    assert!(set(Place::PreMain, &"#".repeat(MOST_TEXT + 1)).is_err());
    set(Place::PostVirtualhost, " \n").unwrap();
    assert!(s.0.lock().system.webserver.files.is_empty());
    assert!(
        !format!("{:?}", Op::SetText { place: Place::PreMain, text: Secret("hidden-word".into()) })
            .contains("hidden-word")
    );
}
