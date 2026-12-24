use super::*;
use std::os::unix::fs::symlink;

fn home() -> (Home, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("home");
    fs::create_dir_all(root.join("public_html")).unwrap();
    fs::write(root.join("public_html/index.html"), "hi").unwrap();
    let home = Home {
        root,
        shown: "/home/bob".into(),
        uid: rustix::process::getuid().as_raw(),
        zone: chrono::FixedOffset::east_opt(7200).unwrap(),
        users: HashMap::new(),
        groups: HashMap::new(),
        scanner: viruses::pretend().ok(),
    };
    (home, dir)
}

fn s(text: &str) -> String {
    text.into()
}

fn read(h: &Home, path: &str) -> String {
    fs::read_to_string(h.root.join(path)).unwrap()
}

fn names(reply: Result<Reply>) -> Vec<String> {
    match reply.unwrap() {
        Reply::Entries { entries, .. } => entries.into_iter().map(|e| e.name).collect(),
        other => panic!("{other:?}"),
    }
}

fn save(h: &Home, dir: &str, file: &str, text: &str) -> Result<Reply> {
    h.run(Work::Save { dir: s(dir), file: s(file), content: Content(text.into()) })
}

#[test]
fn paths_stay_in_the_home() {
    let (h, dir) = home();
    fs::write(dir.path().join("secret"), "s").unwrap();
    symlink(dir.path(), h.root.join("out")).unwrap();
    symlink("../..", h.root.join("up")).unwrap();
    symlink("/home/bob/public_html", h.root.join("www")).unwrap();
    symlink("loop", h.root.join("loop")).unwrap();
    let find = |text: &str, outside| h.find(text, Last::Follow, outside).map(|f| h.show(&f));
    for (text, found) in [
        ("public_html", "/home/bob/public_html"),
        ("/home/bob/public_html/", "/home/bob/public_html"),
        ("/home/bob", "/home/bob"),
        ("/", "/home/bob"),
        ("", "/home/bob"),
        ("www/index.html", "/home/bob/public_html/index.html"),
        ("/home/bobby/x", "/home/bob/home/bobby/x"),
        ("../../etc/passwd", "/home/bob/etc/passwd"),
        ("up/etc/passwd", "/home/bob/etc/passwd"),
        ("/home/bob/../alice/x", "/home/bob/alice/x"),
    ] {
        assert_eq!(find(text, Outside::Under).as_deref(), Ok(found), "{text}");
    }
    for text in ["../x", "up/x", "/etc/passwd", "/home/bobby/x", "out/secret", ".trash/x", "a\nb"] {
        assert!(find(text, Outside::Refuse).is_err(), "{text}");
    }
    assert!(find("loop", Outside::Under).is_err());
    assert!(h.run(Work::Read { dir: s("out"), file: s("secret") }).is_err());
    assert!(h.run(Work::Delete { path: s("/home/bob") }).is_err());
    // The link goes, and not what it points to.
    h.run(Work::Delete { path: s("out") }).unwrap();
    assert!(dir.path().join("secret").exists());
}

#[test]
fn files_are_saved_as_a_whole_and_keep_their_permissions() {
    let (h, _dir) = home();
    save(&h, "public_html", "new.txt", "a").unwrap();
    let mode = |p: &str| fs::metadata(h.root.join(p)).unwrap().mode() & 0o7777;
    assert_eq!(mode("public_html/new.txt"), 0o644);
    h.run(Work::Permissions { path: s("public_html/new.txt"), mode: 0o600 }).unwrap();
    save(&h, "public_html", "new.txt", "b").unwrap();
    assert_eq!((mode("public_html/new.txt"), read(&h, "public_html/new.txt")), (0o600, s("b")));
    symlink("public_html/new.txt", h.root.join("link")).unwrap();
    save(&h, "/", "link", "c").unwrap();
    assert_eq!(read(&h, "public_html/new.txt"), "c");
    assert!(h.root.join("link").is_symlink());
    h.run(Work::Permissions { path: s("public_html/new.txt"), mode: 0o444 }).unwrap();
    assert!(save(&h, "public_html", "new.txt", "d").unwrap_err().contains("read-only"));
    assert!(save(&h, "missing", "x", "").is_err());
    assert!(save(&h, "", "public_html", "").is_err());
    assert!(save(&h, "", "../x", "").is_err());
    assert!(h.run(Work::Permissions { path: s("link"), mode: 0o777 }).is_err());
    assert_eq!(fs::read_dir(h.root.join(OWN)).unwrap().count(), 0, "nothing is left over");
}

#[test]
fn copying_and_moving_never_replace_anything() {
    let (h, _dir) = home();
    let copy = |a: &str, b: &str| h.run(Work::Copy { from: s(a), to: s(b) });
    let mv = |a: &str, b: &str, same_dir| h.run(Work::Move { from: s(a), to: s(b), same_dir });
    fs::create_dir(h.root.join("sub")).unwrap();
    symlink("index.html", h.root.join("public_html/link")).unwrap();
    copy("public_html", "sub").unwrap();
    assert!(fs::symlink_metadata(h.root.join("sub/public_html/link")).unwrap().is_symlink());
    let time = |p: &str| fs::metadata(h.root.join(p)).unwrap().modified().unwrap();
    assert_eq!(time("public_html/index.html"), time("sub/public_html/index.html"));
    assert!(copy("public_html", "sub").unwrap_err().contains("already exists"));
    assert!(copy("public_html", "public_html/inner").is_err());
    assert!(mv("public_html/index.html", "public_html/link", true).is_err());
    assert!(mv("public_html/index.html", "sub", true).is_err(), "a new name is not a folder");
    assert!(mv("public_html/index.html", "sub/other.html", true).is_err());
    mv("public_html/index.html", "/home/bob", false).unwrap();
    assert_eq!(read(&h, "index.html"), "hi");
}

#[test]
fn the_trash_knows_where_things_were() {
    let (h, _dir) = home();
    let trash = |p: &str| match h.run(Work::Trash { path: s(p) }).unwrap() {
        Reply::Trashed { leaf, .. } => leaf,
        other => panic!("{other:?}"),
    };
    let restore = |p: &str| h.run(Work::Restore { path: s(p) });
    assert_eq!(trash("public_html/index.html"), "index.html");
    save(&h, "public_html", "index.html", "second").unwrap();
    assert_eq!(trash("public_html/index.html"), "index.html.2");
    h.run(Work::Delete { path: s("public_html") }).unwrap();
    restore("public_html/index.html").unwrap();
    assert_eq!(read(&h, "public_html/index.html"), "second");
    assert!(restore(".trash/index.html").unwrap_err().contains("already exists"));
    assert!(h.run(Work::Trash { path: s(".trash/index.html") }).is_err());
    assert!(h.run(Work::DeleteTrashed { path: s("public_html/index.html") }).is_err());
    assert!(h.run(Work::DeleteTrashed { path: s(".trash") }).is_err());
    h.run(Work::EmptyTrash { older_than: 3 }).unwrap();
    assert!(h.root.join(".trash/index.html").exists());
    h.run(Work::DeleteTrashed { path: s(".trash/index.html") }).unwrap();
    assert!(restore("public_html/index.html").is_err());
    trash("public_html/index.html");
    // A record that the customer changed cannot lead out of the home either.
    let record = h.root.join(".trash/.panelkeel.json");
    fs::write(&record, r#"{"index.html":{"path":"../../out/x","at":1}}"#).unwrap();
    restore(".trash/index.html").unwrap();
    assert_eq!(read(&h, "out/x"), "second");
    trash("out");
    h.run(Work::EmptyTrash { older_than: 0 }).unwrap();
    assert_eq!(fs::read_dir(h.root.join(".trash")).unwrap().count(), 1);
    fs::remove_dir_all(h.root.join(".trash")).unwrap();
    symlink("public_html", h.root.join(".trash")).unwrap();
    assert!(h.run(Work::EmptyTrash { older_than: 0 }).is_err());
}

#[test]
fn archives_give_back_what_went_in() {
    let (h, _dir) = home();
    symlink("index.html", h.root.join("public_html/link")).unwrap();
    fs::create_dir(h.root.join("public_html/Φάκελος")).unwrap();
    fs::write(h.root.join("public_html/Φάκελος/run.sh"), "x").unwrap();
    fs::set_permissions(h.root.join("public_html/Φάκελος/run.sh"), Permissions::from_mode(0o750)).unwrap();
    let pack = |sources: &[&str], to: &str, kind| {
        h.run(Work::Compress { sources: sources.iter().map(|p| s(p)).collect(), to: s(to), kind })
    };
    let unpack = |from: &str, to: &str| h.run(Work::Extract { from: s(from), to: s(to), utf8_names: false });
    for (n, (kind, end)) in
        [(Archive::Zip, "zip"), (Archive::Tar, "tar"), (Archive::TarGz, "TGZ"), (Archive::TarBz2, "tar.bz2")]
            .into_iter()
            .enumerate()
    {
        let (file, to) = (format!("backups/a.{end}"), format!("back{n}"));
        let Reply::Archive { output, .. } = pack(&["public_html"], &file, kind).unwrap() else { panic!() };
        assert_eq!(
            output,
            "public_html/\npublic_html/index.html\npublic_html/link\npublic_html/Φάκελος/\npublic_html/Φάκελος/run.sh\n"
        );
        let Reply::Archive { output: again, .. } = unpack(&file, &to).unwrap() else { panic!() };
        assert_eq!(output, again, "{end}");
        let script = h.root.join(&to).join("public_html/Φάκελος/run.sh");
        assert_eq!(fs::metadata(script).unwrap().mode() & 0o777, 0o750);
        assert_eq!(read(&h, &format!("{to}/public_html/link")), "hi");
        // Again over the same files.
        unpack(&file, &to).unwrap();
        let view = h.run(Work::View { dir: s("backups"), file: format!("a.{end}") }).unwrap();
        let Reply::View { view: View::Listing, content: Some(list), .. } = view else { panic!("{view:?}") };
        assert!(list.contains("public_html/index.html"), "{list}");
    }
    pack(&["public_html/index.html"], "public_html/index.html.gz", Archive::Gz).unwrap();
    fs::remove_file(h.root.join("public_html/index.html")).unwrap();
    unpack("public_html/index.html.gz", "/home/bob").unwrap();
    assert_eq!(read(&h, "public_html/index.html"), "hi");
    assert!(pack(&["public_html"], "x.gz", Archive::Gz).is_err());
    assert!(pack(&["public_html"], "public_html/x.zip", Archive::Zip).is_err(), "into itself");
    assert!(pack(&["public_html", "backups/a.zip"], "x.zip", Archive::Zip).is_err(), "two folders");
    assert!(pack(&["public_html"], "/tmp/x.zip", Archive::Zip).is_err());
    assert!(pack(&["public_html"], "backups", Archive::Zip).is_err());
    assert!(unpack("backups/a.zip", "/etc").is_err());
    assert!(unpack("backups/a.zip", ".trash/x").is_err());
    assert_eq!(fs::read_dir(h.root.join(OWN)).unwrap().count(), 0);
}

#[test]
fn an_archive_cannot_write_outside_its_folder() {
    let (h, _dir) = home();
    let header = |kind, size| {
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(kind);
        header.set_size(size);
        header.set_mode(0o6777);
        header
    };
    let make = |file: &str, build: &dyn Fn(&mut tar::Builder<File>)| {
        let mut tar = tar::Builder::new(File::create(h.root.join(file)).unwrap());
        build(&mut tar);
        tar.finish().unwrap();
        h.run(Work::Extract { from: s(file), to: s("in"), utf8_names: false })
    };
    let through_link = make("link.tar", &|tar| {
        tar.append_link(&mut header(tar::EntryType::Symlink, 0), "a", "../public_html").unwrap();
        tar.append_data(&mut header(tar::EntryType::Regular, 1), "a/index.html", &b"x"[..]).unwrap();
    });
    assert!(through_link.unwrap_err().contains("not a folder"));
    let through_hard_link = make("hard.tar", &|tar| {
        tar.append_link(&mut header(tar::EntryType::Link, 0), "b", "a/index.html").unwrap();
    });
    assert!(through_hard_link.is_err());
    let up = make("up.tar", &|tar| {
        let mut h = header(tar::EntryType::Regular, 1);
        h.as_old_mut().name[..5].copy_from_slice(b"../up");
        h.set_cksum();
        tar.append(&h, &b"x"[..]).unwrap();
    });
    assert!(up.is_err());
    assert_eq!(read(&h, "public_html/index.html"), "hi");
    assert!(!h.root.join("up").exists());
    make("bits.tar", &|tar| {
        tar.append_data(&mut header(tar::EntryType::Regular, 1), "/abs", &b"x"[..]).unwrap_or_else(|_| {
            tar.append_data(&mut header(tar::EntryType::Regular, 1), "abs", &b"x"[..]).unwrap();
        });
    })
    .unwrap();
    assert_eq!(fs::metadata(h.root.join("in/abs")).unwrap().mode() & 0o7777, 0o777, "without setuid");
}

#[test]
fn uploads_wait_until_they_get_their_place() {
    let (h, _dir) = home();
    let upload = |text: &str| match h.receive(text.as_bytes()).unwrap() {
        Reply::Received { id, .. } => id,
        other => panic!("{other:?}"),
    };
    let place = |id: &str, name: &str, overwrite| {
        h.run(Work::Place { id: s(id), dir: s("public_html/new/deep"), name: s(name), mode: Some(0o6640), overwrite })
    };
    let id = upload("one");
    place(&id, "a.txt", false).unwrap();
    assert_eq!(fs::metadata(h.root.join("public_html/new/deep/a.txt")).unwrap().mode() & 0o7777, 0o640);
    assert!(place(&id, "b.txt", false).is_err(), "used up");
    assert!(place(&upload("two"), "a.txt", false).unwrap_err().contains("already exists"));
    place(&upload("two"), "a.txt", true).unwrap();
    assert_eq!(read(&h, "public_html/new/deep/a.txt"), "two");
    for name in ["..", "a/b", "", "a\nb"] {
        assert!(place(&upload("x"), name, true).is_err(), "{name:?}");
    }
    assert!(place("../public_html/index.html", "c", true).is_err());
    assert_eq!(fs::read_dir(h.root.join(OWN)).unwrap().count(), 0);
}

#[test]
fn files_are_found_and_shown() {
    let (h, _dir) = home();
    save(&h, "", "notes.txt", "a\nb").unwrap();
    fs::write(h.root.join("data"), b"\0\x01").unwrap();
    fs::write(h.root.join("fake.png"), b"x").unwrap();
    let search = |pattern: &str, deep| h.run(Work::Search { dir: s("/"), pattern: s(pattern), deep });
    assert_eq!(names(search(r"\.html$", true)), ["index.html"]);
    assert!(names(search(r"\.html$", false)).is_empty());
    assert!(search("(", true).is_err());
    let complete = |path: &str, all| h.run(Work::Complete { path: s(path), all });
    assert_eq!(names(complete("pub", false)), ["public_html"]);
    assert_eq!(names(complete("/home/bob/public_html/in", false)), ["index.html"]);
    assert_eq!(names(complete("public_html", true)), ["index.html"]);
    let view = |file: &str| match h.run(Work::View { dir: s(""), file: s(file) }).unwrap() {
        Reply::View { view, content, .. } => (view, content),
        other => panic!("{other:?}"),
    };
    assert_eq!(view("notes.txt"), (View::Text, Some(s("a\nb"))));
    assert_eq!(view("data"), (View::Embed, None));
    assert_eq!(view("fake.png"), (View::Image, None));
    // A pipe must not hold up the program.
    std::process::Command::new("mkfifo").arg(h.root.join("pipe")).status().unwrap();
    assert!(h.run(Work::Read { dir: s(""), file: s("pipe") }).is_err());
    let (reply, mut file) = h.send("notes.txt").unwrap();
    let mut text = String::new();
    file.read_to_string(&mut text).unwrap();
    assert!(matches!(reply, Reply::Entry(e) if e.size == 3) && text == "a\nb");
}

mod folders {
    use super::*;
    use panelkeel_proto::Secret;
    use panelkeel_proto::files::folders::{Folder, Index, Reply as R, Work as W};

    fn work(h: &Home, w: W) -> Result<R> {
        match h.run(Work::Folder(w))? {
            Reply::Folder(r) => Ok(*r),
            other => panic!("{other:?}"),
        }
    }
    fn folder(h: &Home, w: W) -> Folder {
        match work(h, w).unwrap() {
            R::Folder(f) => f,
            other => panic!("{other:?}"),
        }
    }
    fn look(h: &Home) -> Folder {
        folder(h, W::Look { dir: s("public_html") })
    }
    fn protect(h: &Home, name: Option<&str>) -> Result<R> {
        work(h, W::Protect { dir: s("public_html"), name: name.map(s) })
    }

    #[test]
    fn protection_keeps_the_customers_lines() {
        let (h, _dir) = home();
        let file = h.root.join("public_html/.htaccess");
        let own = "# mine\nRewriteEngine On\n<Files \"x\">\n  Require all denied\n  AuthName \"inner\"\n</Files>\nauthtype basic\nAuthName \\\n  old\nRedirect /a /b";
        fs::write(&file, own).unwrap();
        assert!(!look(&h).protected);
        protect(&h, Some("Say \"hi\" \\ now")).unwrap();
        let now = look(&h);
        assert!(now.protected);
        assert_eq!(now.name, "Say \"hi\" \\ now");
        assert_eq!(now.users_file, "/home/bob/.htpasswds/public_html/passwd");
        let text = fs::read_to_string(&file).unwrap();
        assert_eq!(
            text,
            "# mine\nRewriteEngine On\n<Files \"x\">\n  Require all denied\n  AuthName \"inner\"\n</Files>\nRedirect /a /b\nAuthType Basic\nAuthName \"Say \\\"hi\\\" \\\\ now\"\nAuthUserFile \"/home/bob/.htpasswds/public_html/passwd\"\nRequire valid-user\n"
        );
        protect(&h, None).unwrap();
        assert!(!look(&h).protected);
        assert!(fs::read_to_string(&file).unwrap().ends_with("Redirect /a /b\n"));
        for bad in ["", " ", "a\nRequire all granted"] {
            assert!(protect(&h, Some(bad)).is_err());
        }
        // One open way in is enough to make a password worthless.
        fs::write(&file, "Require all granted\n").unwrap();
        assert!(protect(&h, Some("x")).unwrap_err().contains("without a password"));
        fs::write(&file, "AuthType Basic\nAuthUserFile /x\nRequire valid-user\nSatisfy Any\n").unwrap();
        assert!(!look(&h).protected);
    }

    #[test]
    fn users() {
        let (h, _dir) = home();
        let add = |user: &str, password: &str| {
            work(&h, W::AddUser { dir: s("public_html"), user: s(user), password: Secret(s(password)) })
        };
        let users = || match work(&h, W::Users { dir: s("public_html") }).unwrap() {
            R::Users(u) => u,
            other => panic!("{other:?}"),
        };
        assert!(users().is_empty());
        add("ann", "one").unwrap();
        add("ben", "two").unwrap();
        add("ann", "three").unwrap();
        assert_eq!(users(), ["ben", "ann"]);
        let text = fs::read_to_string(h.root.join(".htpasswds/public_html/passwd")).unwrap();
        let hash = text.lines().last().unwrap().strip_prefix("ann:").unwrap();
        use sha_crypt::{PasswordVerifier, ShaCrypt};
        assert!(ShaCrypt::default().verify_password(b"three", hash).is_ok() && hash.starts_with("$6$"));
        for (user, password) in [("", "x"), ("a:b", "x"), ("a\nb", "x"), ("a", ""), ("a", "x\ny")] {
            assert!(add(user, password).is_err());
        }
        work(&h, W::DeleteUser { dir: s("public_html"), user: s("ann") }).unwrap();
        assert!(work(&h, W::DeleteUser { dir: s("public_html"), user: s("ann") }).is_err());
        assert_eq!(users(), ["ben"]);
        // A file of the customer's own is used if the web server uses it.
        let own = "AuthType Basic\nAuthUserFile /home/bob/mine\nRequire valid-user\n";
        fs::write(h.root.join("public_html/.htaccess"), own).unwrap();
        add("cat", "x").unwrap();
        assert_eq!(users(), ["cat"]);
        assert!(h.root.join("mine").exists());
        let away = own.replace("/home/bob/mine", "/home/alice/passwd");
        fs::write(h.root.join("public_html/.htaccess"), away).unwrap();
        assert_eq!(users(), ["ben"]);
    }

    #[test]
    fn visitors_with_too_many_sign_ins() {
        let (h, _dir) = home();
        let file = h.root.join("public_html/.htaccess");
        protect(&h, Some("x")).unwrap();
        let dir = || s("public_html");
        for user in ["ann", "ben"] {
            work(&h, W::AddUser { dir: dir(), user: s(user), password: Secret(s("long words")) }).unwrap();
        }
        let closed = || match work(&h, W::ClosedUsers { dir: dir() }) {
            Ok(R::Users(u)) => u,
            _ => panic!(),
        };
        for _ in 0..2 {
            work(&h, W::CloseUser { dir: dir(), user: s("ann") }).unwrap();
        }
        assert!(work(&h, W::CloseUser { dir: dir(), user: s("cat") }).is_err());
        assert_eq!(closed(), ["ann"]);
        assert!(read(&h, ".htpasswds/public_html/passwd").starts_with("ann:!$6$"));
        work(&h, W::AddUser { dir: dir(), user: s("ann"), password: Secret(s("other words")) }).unwrap();
        assert!(closed().is_empty());

        let before = fs::read_to_string(&file).unwrap();
        let away = |users: &[&str], to: &str| {
            let users = users.iter().map(|u| s(u)).collect();
            work(&h, W::TurnAway { dir: dir(), users, to: s(to), until: 1_798_113_600 })
        };
        away(&[], "").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), before);
        for _ in 0..2 {
            away(&["ann", "a.b+c"], "https://x.example/%20$1?a=b#c").unwrap();
            let text = fs::read_to_string(&file).unwrap();
            assert!(text.ends_with(&before), "{text}");
            let lines: Vec<_> = text.lines().take(6).collect();
            assert!(lines[2].starts_with("RewriteCond %{TIME} <202612"), "{text}");
            assert_eq!(lines[3], r"RewriteCond %{REMOTE_USER} ^(ann|a\.b\+c)$");
            assert_eq!(lines[4], r#"RewriteRule "^" https://x.example/\%20\$1?a=b#c [R=302,L,NE]"#);
        }
        // Rules of a folder above go on, because the lines join them.
        let rules = "<IfModule mod_rewrite.c>\nRewriteEngine On\n</IfModule>\n";
        fs::write(&file, rules).unwrap();
        fs::create_dir_all(h.root.join("public_html/a b.c/d")).unwrap();
        let deep = |users: &[&str]| {
            let users = users.iter().map(|u| s(u)).collect();
            let to = s("https://x.example/");
            work(&h, W::TurnAway { dir: s("public_html/a b.c/d"), users, to, until: 1_798_113_600 })
        };
        deep(&["ann"]).unwrap();
        let text = fs::read_to_string(&file).unwrap();
        assert!(text.contains("RewriteRule \"^a\\\\ b\\\\.c/d(/|$)\" https") && text.ends_with(rules), "{text}");
        assert!(!h.root.join("public_html/a b.c/d/.htaccess").exists());
        away(&["ann"], "https://x.example/").unwrap();
        away(&[], "").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), text);
        deep(&[]).unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), rules);
        fs::write(&file, &before).unwrap();
        for bad in ["https://x/ [F]", "https://x/\nRequire all granted", ""] {
            assert!(away(&["ann"], bad).is_err(), "{bad}");
        }
        assert!(away(&["a|b"], "https://x.example/").is_err());
        away(&[], "").unwrap();
        assert_eq!(fs::read_to_string(&file).unwrap(), before);
        fs::write(&file, "RewriteEngine off\n").unwrap();
        assert!(away(&["ann"], "https://x.example/").unwrap_err().contains("RewriteEngine off"));
    }

    #[test]
    fn indexes() {
        let (h, _dir) = home();
        let file = h.root.join("public_html/.htaccess");
        fs::write(&file, "Options +Indexes +MultiViews\nIndexOptions +FancyIndexing\n").unwrap();
        for index in [Index::Off, Index::Plain, Index::Detailed] {
            assert_eq!(folder(&h, W::List { dir: s("public_html"), index }).index, index);
        }
        // The line with another option stays, so it speaks again.
        assert_eq!(folder(&h, W::List { dir: s("public_html"), index: Index::Inherit }).index, Index::Plain);
        assert_eq!(fs::read_to_string(&file).unwrap(), "Options +Indexes +MultiViews\n");
        fs::create_dir(h.root.join("public_html/sub")).unwrap();
        let R::Around { home, parent, current, children } = work(&h, W::LookAround { dir: s("public_html") }).unwrap()
        else {
            panic!()
        };
        assert_eq!((home.path.as_str(), parent.path.as_str()), ("/home/bob", "/home/bob"));
        assert_eq!((current.index, children[0].path.as_str()), (Index::Plain, "/home/bob/public_html/sub"));
        assert_eq!(children[0].index, Index::Inherit);
    }
}

mod keys {
    use super::*;
    use panelkeel_proto::Secret;
    use panelkeel_proto::files::keys::{Key, Reply as R, Work as W};
    use ssh_key::PrivateKey;

    fn work(h: &Home, w: W) -> Result<R> {
        match h.run(Work::Key(w))? {
            Reply::Key(r) => Ok(r),
            other => panic!("{other:?}"),
        }
    }
    fn list(h: &Home, public: bool) -> Vec<Key> {
        match work(h, W::List { public }).unwrap() {
            R::Keys(k) => k,
            other => panic!("{other:?}"),
        }
    }
    fn make(h: &Home, name: &str, passphrase: Option<&str>) -> Result<R> {
        let passphrase = passphrase.map(|p| Secret(s(p)));
        work(h, W::Make { name: s(name), bits: 2048, comment: s("my laptop"), passphrase })
    }

    #[test]
    fn a_key_opens_the_account_only_after_it_was_allowed() {
        let (h, _dir) = home();
        assert!(list(&h, true).is_empty());
        make(&h, "id_rsa", Some("secret words")).unwrap();
        let ssh = h.root.join(".ssh");
        let mode = |n: &str| fs::metadata(ssh.join(n)).unwrap().permissions().mode() & 0o777;
        assert_eq!((mode(""), mode("id_rsa"), mode("id_rsa.pub")), (0o700, 0o600, 0o644));
        let text = fs::read_to_string(ssh.join("id_rsa")).unwrap();
        let key = PrivateKey::from_openssh(&text).unwrap();
        assert!(key.is_encrypted() && key.decrypt("wrong").is_err() && key.decrypt("secret words").is_ok());
        let private = list(&h, false);
        assert!(private.len() == 1 && private[0].has_public && private[0].access.is_none());
        assert_eq!(list(&h, true)[0].access, None);

        fs::write(ssh.join("authorized_keys"), "# mine\nnot a key\n").unwrap();
        work(&h, W::Authorize { name: s("id_rsa"), on: true }).unwrap();
        work(&h, W::Authorize { name: s("id_rsa.pub"), on: true }).unwrap();
        assert_eq!(list(&h, true)[0].access.as_deref(), Some(""));
        let access = fs::read_to_string(ssh.join("authorized_keys")).unwrap();
        let line = fs::read_to_string(ssh.join("id_rsa.pub")).unwrap();
        assert_eq!(access, format!("# mine\nnot a key\n{line}"));
        assert!(line.ends_with(" my laptop\n"));
        fs::write(ssh.join("authorized_keys"), format!("# mine\nfrom=\"192.0.2.1\" {line}")).unwrap();
        assert_eq!(list(&h, true)[0].access.as_deref(), Some("from=\"192.0.2.1\""));

        // Another with the same name puts the first aside.
        make(&h, "id_rsa", None).unwrap();
        assert_eq!((list(&h, true).len(), list(&h, false).len()), (2, 2));
        let old = list(&h, true).into_iter().find(|k| k.access.is_some()).unwrap();
        assert!(old.file.starts_with("id_rsa.") && old.file.ends_with(".pub"));
        work(&h, W::Delete { name: old.file, keep_access: false }).unwrap();
        assert_eq!(fs::read_to_string(ssh.join("authorized_keys")).unwrap(), "# mine\n");
    }

    #[test]
    fn imports() {
        let (h, _dir) = home();
        make(&h, "a", Some("secret words")).unwrap();
        let read = |n: &str| fs::read_to_string(h.root.join(".ssh").join(n)).unwrap();
        let (private, public) = (read("a"), read("a.pub"));
        let import = |name: &str, key: &str, passphrase: Option<&str>| {
            let passphrase = passphrase.map(|p| Secret(s(p)));
            work(&h, W::Import { name: Some(s(name)), key: Secret(s(key)), passphrase })
        };
        import("b", &private.replace('\n', "\r\n"), Some("secret words")).unwrap();
        assert_eq!(
            (read("b"), read("b.pub").trim().split(' ').nth(1)),
            (private.clone(), public.trim().split(' ').nth(1))
        );
        import("c", &public, None).unwrap();
        assert_eq!(read("c.pub"), public);
        assert!(import("b", &private, None).unwrap_err().contains("already"));
        assert!(import("d", &private, Some("wrong")).unwrap_err().contains("passphrase"));
        assert!(import("d", "-----BEGIN RSA PRIVATE KEY-----\nx\n-----END RSA PRIVATE KEY-----", None).is_err());
        for bad in ["", "hello", &format!("{public}command=\"x\" {public}"), &format!("command=\"x\" {public}")] {
            assert!(import("d", bad, None).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_stay_in_their_folder_and_off_the_servers_files() {
        let (h, _dir) = home();
        fs::create_dir(h.root.join(".ssh")).unwrap();
        fs::write(h.root.join(".ssh/other"), "a note").unwrap();
        for bad in ["../x", "a/b", ".x", "", "authorized_keys", "config", "rc", "rc.pub", "a b", "ä"] {
            assert!(make(&h, bad, None).is_err(), "{bad}");
            assert!(work(&h, W::Delete { name: s(bad), keep_access: false }).is_err(), "{bad}");
            assert!(work(&h, W::Fetch { name: s(bad) }).is_err(), "{bad}");
        }
        // Not a key, so its text stays here.
        assert!(matches!(work(&h, W::Fetch { name: s("other") }), Ok(R::Text(None))));
        assert!(matches!(work(&h, W::Fetch { name: s("none") }), Ok(R::Text(None))));
        assert!(work(&h, W::Make { name: s("a"), bits: 1024, comment: s(""), passphrase: None }).is_err());
    }
}

#[test]
fn a_scan_sees_every_file_and_follows_no_link() {
    let (h, dir) = home();
    let outside = dir.path().join("outside");
    fs::write(&outside, "VIRUS").unwrap();
    symlink(&outside, h.root.join("link")).unwrap();
    fs::create_dir_all(h.root.join("mail/cur")).unwrap();
    for (name, text) in [("a", "VIRUS"), ("b.x", "good"), ("mail/cur/1", "VIRUS"), ("public_html/z", "VIRUS")] {
        fs::write(h.root.join(name), text).unwrap();
    }
    let Reply::Counted { files: 5, bytes: 21 } = h.run(Work::CountFiles { dir: s("") }).unwrap() else { panic!() };
    let scan = Work::Scan { dir: s(""), after: s(""), seconds: 9 };
    let Reply::Scanned { files: 5, found, end: true, .. } = h.run(scan).unwrap() else { panic!() };
    let paths: Vec<_> = found.into_iter().map(|f| f.0).collect();
    assert_eq!(paths, ["/home/bob/a", "/home/bob/mail/cur/1", "/home/bob/public_html/z"]);
}

#[test]
fn a_later_piece_sees_only_the_rest() {
    let (h, _dir) = home();
    fs::write(h.root.join("public_html/z"), "VIRUS").unwrap();
    let after = "public_html/index.html".bytes().map(|b| format!("{b:02x}")).collect();
    let Reply::Scanned { files: 1, found, end: true, .. } =
        h.run(Work::Scan { dir: s(""), after, seconds: 9 }).unwrap()
    else {
        panic!()
    };
    assert_eq!(found, [(s("/home/bob/public_html/z"), s("Test.Virus"))]);
}

#[test]
fn files_with_viruses_go_or_are_locked_away() {
    let (h, dir) = home();
    let outside = dir.path().join("outside");
    fs::write(&outside, "keep").unwrap();
    symlink(dir.path(), h.root.join("out")).unwrap();
    symlink(&outside, h.root.join("log")).unwrap();
    fs::create_dir_all(h.root.join("mail/cur")).unwrap();
    for name in ["a", "b", "c", "mail/cur/1"] {
        fs::write(h.root.join(name), "VIRUS").unwrap();
    }
    let files = [
        ("/home/bob/a", Cure::Delete),
        ("b", Cure::Quarantine),
        ("c", Cure::CleanseMailbox),
        ("mail/cur/1", Cure::CleanseMailbox),
        ("out/outside", Cure::Delete),
        ("index", Cure::Ignore),
    ];
    let files = files.map(|(p, c)| (s(p), c)).into();
    let Reply::Cured(done) = h.run(Work::Cure { files, log: s("log") }).unwrap() else { panic!() };
    let states: Vec<_> = done.iter().map(|d| d.1.as_str()).collect();
    assert_eq!(states, ["deleted", "quarantined", "error", "mailbox-cleansed", "error", "no-action"]);
    assert_eq!(fs::read_to_string(&outside).unwrap(), "keep");
    assert!(!h.root.join("a").exists() && h.root.join("c").exists());
    assert!(read(&h, "log").lines().last().unwrap().contains("\"done\""));
    let locked: Vec<_> = fs::read_dir(h.root.join(".panelkeel/quarantine")).unwrap().flatten().collect();
    assert_eq!((locked.len(), locked[0].metadata().unwrap().mode() & 0o777), (1, 0o600));
}

mod tools {
    use super::*;
    use image::{DynamicImage, GenericImageView, ImageFormat, Rgba, RgbaImage};
    use panelkeel_proto::files::tools::{Reply as Answer, Work as Tool};

    fn tool(h: &Home, work: Tool) -> Result<Answer> {
        h.tool(work)
    }

    fn picture(h: &Home, path: &str, width: u32, height: u32) {
        let image = DynamicImage::from(RgbaImage::from_pixel(width, height, Rgba([200, 10, 10, 0])));
        image.save_with_format(h.root.join(path), ImageFormat::Png).unwrap();
    }

    #[test]
    fn sizes_count_each_file_once() {
        let (h, _dir) = home();
        fs::create_dir_all(h.root.join("a/deep")).unwrap();
        fs::write(h.root.join("a/deep/big"), vec![1; 100_000]).unwrap();
        fs::hard_link(h.root.join("a/deep/big"), h.root.join("a/again")).unwrap();
        symlink("/usr", h.root.join("a/out")).unwrap();
        let sizes = |path: &str| match tool(&h, Tool::Sizes { path: s(path) }).unwrap() {
            Answer::Sizes { folder, inside } => (folder, inside),
            other => panic!("{other:?}"),
        };
        let (all, inside) = sizes("");
        assert_eq!(inside.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(), ["a", "public_html"]);
        let a = inside[0].inside.unwrap();
        assert!((100_000..150_000).contains(&a.all) && a.all == a.mine && a.folders == 1, "{a:?}");
        assert!(all.inside.unwrap().all >= a.all && all.inside.unwrap().folders == 2);
        assert_eq!(sizes("a/../..").0.name, sizes("a").0.name, "two dots are taken away, as documented");
        assert_eq!(sizes("/etc").1.len(), 2, "a slash is the home, as documented");
    }

    #[test]
    fn only_the_trash_is_deleted_for_good() {
        let (h, _dir) = home();
        assert!(matches!(tool(&h, Tool::TrashSize), Ok(Answer::Trash(None))));
        fs::create_dir_all(h.root.join("sub/locked")).unwrap();
        fs::write(h.root.join("sub/locked/x"), "abc").unwrap();
        fs::set_permissions(h.root.join("sub/locked"), Permissions::from_mode(0o000)).unwrap();
        h.run(Work::Trash { path: s("sub") }).unwrap();
        assert!(matches!(tool(&h, Tool::TrashSize), Ok(Answer::Trash(Some((_, 1))))));
        symlink("../public_html", h.root.join(".trash/out")).unwrap();
        let gone = |path: &str| tool(&h, Tool::DeleteForGood { path: s(path) });
        for wrong in
            ["public_html", ".trash", ".trash/../public_html", ".trash/out/index.html", ".trash/.panelkeel.json"]
        {
            assert!(gone(wrong).is_err(), "{wrong}");
        }
        assert!(matches!(gone(".trash/sub"), Ok(Answer::Yes(true))));
        assert!(matches!(gone(".trash/sub"), Ok(Answer::Yes(false))));
        gone(".trash/out").unwrap();
        assert_eq!(read(&h, "public_html/index.html"), "hi");
        assert!(h.trash_items().unwrap().1.is_empty());
    }

    #[test]
    fn values_stay_under_their_names() {
        let (h, _dir) = home();
        let set =
            |name: &str, value: &str| tool(&h, Tool::SetValues { values: [(s(name), s(value))].into() }).map(|_| ());
        set("one", "1").unwrap();
        set("one", "2").unwrap();
        for wrong in ["", ".x", "a/b", "..", &"x".repeat(129)] {
            assert!(set(wrong, "x").is_err(), "{wrong}");
        }
        assert!(set("long", &"x".repeat(2049)).is_err());
        let Ok(Answer::Values(all)) = tool(&h, Tool::Values { names: vec![s("one"), s("none")] }) else { panic!() };
        assert_eq!(all, [(s("one"), s("2"))].into());
        for value in ["a", "b"] {
            tool(&h, Tool::SetScope { scope: s("screen"), values: [(s(value), s("1"))].into() }).unwrap();
        }
        let Ok(Answer::Values(all)) = tool(&h, Tool::Scope { scope: s("screen") }) else { panic!() };
        assert_eq!(all.len(), 2);
        assert!(tool(&h, Tool::Scope { scope: s("../nvdata/one") }).is_err());
    }

    #[test]
    fn types_of_files_change_without_harm_to_other_lines() {
        let (h, _dir) = home();
        let dirs = || vec![s("public_html"), s("gone")];
        let before = "# mine\nAddType text/x-old .old .older\nRewriteEngine on\n";
        fs::write(h.root.join("public_html/.htaccess"), before).unwrap();
        let add =
            |ending: &str, value: &str| tool(&h, Tool::AddType { dirs: dirs(), ending: s(ending), value: s(value) });
        add("wasm", "application/wasm").unwrap();
        add(".OLD", "text/x-new").unwrap();
        for (ending, value) in [("x y", "a/b"), ("x\nRequire", "a/b"), ("x", "a b/c"), ("x", "a"), ("", "a/b")] {
            assert!(add(ending, value).is_err(), "{ending} {value}");
        }
        let text = read(&h, "public_html/.htaccess");
        assert!(text.starts_with("# mine\nAddType \"text/x-old\" .older\nRewriteEngine on\n"), "{text}");
        let Ok(Answer::Types(all)) = tool(&h, Tool::Types { dirs: dirs() }) else { panic!() };
        assert_eq!(all.len(), 3);
        let remove = |v: &str| tool(&h, Tool::RemoveType { dirs: dirs(), value: s(v) });
        assert!(matches!(remove("text/x-new"), Ok(Answer::Yes(true))));
        assert!(matches!(remove("text/x-new"), Ok(Answer::Yes(false))));

        let compress = |types: &[&str]| {
            let types = types.iter().map(|t| s(t)).collect();
            tool(&h, Tool::SetCompressed { dir: s("public_html"), types })
        };
        compress(&["text/html", "image/svg+xml"]).unwrap();
        assert!(compress(&["text/html\nx"]).is_err());
        let Ok(Answer::Compressed(types)) = tool(&h, Tool::Compressed { dir: s("public_html") }) else { panic!() };
        assert_eq!(types.len(), 2);
        compress(&[]).unwrap();
        assert!(!read(&h, "public_html/.htaccess").contains("DEFLATE"));
    }

    #[test]
    fn pictures_are_converted_and_never_replaced() {
        let (h, _dir) = home();
        picture(&h, "a.png", 40, 20);
        let convert = |file: &str, kind: &str| tool(&h, Tool::ConvertImage { file: s(file), kind: s(kind) });
        for kind in ["jpg", "gif", "webp", "bmp", "tiff"] {
            convert("a.png", kind).unwrap();
            assert_eq!(h.image_size(&format!("a.{kind}")).unwrap(), (40, 20));
            assert!(convert("a.png", kind).unwrap_err().contains("already"));
        }
        let jpeg = image::open(h.root.join("a.jpg")).unwrap();
        assert!(jpeg.get_pixel(1, 1).0[1] > 240, "what was transparent is white");
        assert!(convert("a.png", "svg").is_err());
        assert!(convert("public_html/index.html", "png").is_err());

        let resize = |w, h2, keep: Option<&str>| {
            tool(&h, Tool::ResizeImage { file: s("a.png"), width: w, height: h2, keep_as: keep.map(s) })
        };
        resize(10, 10, Some("old.png")).unwrap();
        assert_eq!((h.image_size("a.png").unwrap(), h.image_size("old.png").unwrap()), ((10, 10), (40, 20)));
        assert!(resize(5, 5, Some("old.png")).is_err());
        resize(5, 5, Some("public_html")).unwrap();
        assert_eq!(h.image_size("public_html/a.png").unwrap(), (10, 10));
        assert!(resize(0, 5, None).is_err() && resize(20_000, 20_000, None).is_err());
        assert_eq!(h.image_size("a.png").unwrap(), (5, 5));
    }

    #[test]
    fn one_bad_picture_does_not_stop_the_thumbnails() {
        let (h, _dir) = home();
        fs::create_dir(h.root.join("pics")).unwrap();
        picture(&h, "pics/good.png", 40, 20);
        fs::write(h.root.join("pics/bad.jpg"), "no picture").unwrap();
        // A tiny file that says it is a huge picture.
        let mut bomb = fs::read(h.root.join("pics/good.png")).unwrap();
        bomb[16..24].copy_from_slice(&[0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff]);
        fs::write(h.root.join("pics/bomb.png"), bomb).unwrap();
        let work = Tool::Thumbnails { dir: s("pics"), width: 25, height: 50 };
        let Ok(Answer::Thumbnails(all)) = tool(&h, work) else { panic!() };
        let bad: Vec<_> = all.iter().filter(|t| t.problem.is_some()).map(|t| t.file.as_str()).collect();
        assert_eq!((all.len(), bad), (3, vec!["bad.jpg", "bomb.png"]));
        assert_eq!(h.image_size("pics/thumbnails/tn_good.png").unwrap(), (10, 10));
    }

    #[test]
    fn an_extraction_says_how_far_it_is() {
        let (h, _dir) = home();
        fs::write(h.root.join("public_html/big"), vec![0; 50_000]).unwrap();
        for (kind, name) in [(Archive::Zip, "a.zip"), (Archive::TarGz, "a.tar.gz"), (Archive::Tar, "a.tar")] {
            h.compress(&[s("public_html")], name, kind).unwrap();
            fs::create_dir(h.root.join("to")).unwrap();
            assert!(matches!(tool(&h, Tool::Extraction), Ok(Answer::Extraction(None))));
            tool(&h, Tool::BeginExtraction { archive: s(name), to: s("to") }).unwrap();
            fs::write(h.root.join("to/part"), vec![0; 20_000]).unwrap();
            let Ok(Answer::Extraction(Some(now))) = tool(&h, Tool::Extraction) else { panic!() };
            assert_eq!(now.done, 20_000);
            assert!((50_000..70_000).contains(&now.total), "{name}: {now:?}");
            tool(&h, Tool::EndExtraction).unwrap();
            fs::remove_dir_all(h.root.join("to")).unwrap();
        }
    }

    #[test]
    fn the_mysql_user_is_shown_without_the_password() {
        let (h, _dir) = home();
        let user = || match tool(&h, Tool::MysqlUser) {
            Ok(Answer::Name(name)) => name,
            other => panic!("{other:?}"),
        };
        assert_eq!(user(), None);
        fs::write(h.root.join(".my.cnf"), "[mysqld]\nuser=x\n[client]\npassword=secret\nuser = \"bob\"\n").unwrap();
        assert_eq!(user().as_deref(), Some("bob"));
    }
}
