use super::*;

struct House {
    dir: tempfile::TempDir,
    mailbox: Mailbox,
}

impl House {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let mut mailbox = Mailbox::new(dir.path(), "me@a.example", false, false).unwrap();
        // Writes down what Exim would get: its arguments, then the message.
        mailbox.exim = dir.path().join("exim");
        let sent = dir.path().join("sent");
        let script = format!(
            "#!/bin/sh\n[ ! -e {0}.fail ] || exit 1\n{{ echo \"ARGS $*\"; cat; echo END; }} >> {0}\n",
            sent.display()
        );
        fs::write(&mailbox.exim, script).unwrap();
        fs::set_permissions(&mailbox.exim, fs::Permissions::from_mode(0o755)).unwrap();
        Self { dir, mailbox }
    }

    /// What was sent since the last call.
    fn sent(&self) -> Vec<String> {
        let path = self.dir.path().join("sent");
        let text = fs::read_to_string(&path).unwrap_or_default();
        let _ = fs::remove_file(path);
        text.split("END\n").filter(|t| !t.is_empty()).map(String::from).collect()
    }

    fn get(&self, sender: &str, message: &str) -> Vec<String> {
        self.mailbox.receive(sender, "", message.as_bytes()).unwrap();
        self.sent()
    }

    fn queue(&self) -> Vec<Waiting> {
        match self.mailbox.run(Work::Queue(None)).unwrap() {
            Reply::Queue(q) => q,
            other => panic!("{other:?}"),
        }
    }

    fn list(&self, list: List) -> Vec<String> {
        self.mailbox.lines(Mailbox::file(list)).unwrap()
    }
}

const HELLO: &str = "From: Sam <sam@s.example>\nTo: me@a.example\nSubject: Hello\n\nFrom me.\n";

#[test]
fn an_unknown_sender_is_asked_once_and_gets_in_by_answering() {
    let h = House::new();
    let sent = h.get("Sam@s.example", HELLO);
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0].starts_with("ARGS -i -odb -f <> -- sam@s.example\nFrom: me@a.example\nTo: sam@s.example\n"),
        "{}",
        sent[0]
    );
    let q = h.queue();
    assert_eq!((q.len(), q[0].from.as_str(), q[0].subject.as_str()), (1, "sam@s.example", "Hello"));
    let id = q[0].file.trim_end_matches(".msg").to_owned();
    assert!(sent[0].contains(&format!("\nSubject: verify#{id}\n")));
    assert_eq!(h.get("sam@s.example", &HELLO.replace("Hello", "Again")).len(), 0);

    // Notices of programs are no answer, and do not get one.
    assert_eq!(
        h.get("sam@s.example", &format!("Subject: Re: verify#{id}\nAuto-Submitted: auto-replied\n\nAway\n")).len(),
        0
    );
    assert_eq!(h.queue().len(), 3);
    let sent = h.get("sam@s.example", &format!("From: sam@s.example\nSubject: RE: verify#{id}\n\nYes\n"));
    assert_eq!((sent.len(), h.queue().len()), (4, 0));
    let first = sent.iter().find(|s| s.contains("From me.") && s.contains("Subject: Hello")).unwrap();
    let start = "ARGS -i -odb -- me@a.example\nX-PanelKeel-Checked: <sam@s.example>\nFrom: Sam";
    assert!(first.starts_with(start) && first.ends_with("\n\nFrom me.\n"), "{first}");
    assert!(sent[3].contains("-f <> -- sam@s.example"));
    // From now on, nobody asks.
    assert_eq!(h.list(List::Allow), ["from ^sam\\@s\\.example$"]);
    assert!(h.get("sam@s.example", HELLO)[0].contains("X-PanelKeel-Checked"));
    h.mailbox.receive("sam@s.example", "+shop", HELLO.as_bytes()).unwrap();
    assert!(h.sent()[0].starts_with("ARGS -i -odb -- me+shop@a.example\n"));
    // The same number does not work twice.
    let late = h.get("eve@e.example", &format!("Subject: verify#{id}\n\nYes\n"));
    assert!(late.len() == 1 && late[0].contains("-- eve@e.example"), "{late:?}");
    assert_eq!(h.list(List::Allow).len(), 1);
}

#[test]
fn nobody_is_asked_who_could_be_a_victim_or_a_program() {
    let h = House::new();
    for (sender, headers) in [
        ("", ""),
        ("noreply@s.example", ""),
        ("list-bounces@s.example", ""),
        ("-bp@s.example", ""),
        ("a@s.example", "List-Id: x\n"),
        ("b@s.example", "Precedence: bulk\n"),
        ("c@s.example", "X-Spam-Score: 71\n"),
        ("d@s.example", "X-Spam-Status: Yes, score=5\n"),
        ("me@a.example", ""),
    ] {
        assert_eq!(h.get(sender, &format!("{headers}{HELLO}")), Vec::<String>::new(), "{sender} {headers}");
    }
    assert_eq!(h.queue().len(), 9);
    for n in 0..MOST_ANSWERS + 5 {
        h.mailbox.receive(&format!("x{n}@s.example"), "", HELLO.as_bytes()).unwrap();
    }
    assert_eq!(h.sent().len(), MOST_ANSWERS);
}

#[test]
fn lists_scores_and_forwarding() {
    let h = House::new();
    let set =
        |list, rules: &[&str]| h.mailbox.run(Work::SetList(list, rules.iter().map(|r| (*r).to_owned()).collect()));
    set(List::Allow, &["from \\@s\\.example$"]).unwrap();
    set(List::Ignore, &["subject lottery"]).unwrap();
    set(List::Block, &["from bad\\@b\\.example"]).unwrap();
    assert!(set(List::Block, &["from ("]).is_err());
    h.mailbox.run(Work::SetForwarders(vec!["copy@c.example".into()])).unwrap();
    let sent = h.get("sam@s.example", HELLO);
    assert!(sent[0].starts_with("ARGS -i -odb -f me@a.example -- copy@c.example\nX-Loop: me@a.example\n"), "{sent:?}");
    assert_eq!(sent.len(), 2);
    assert_eq!(h.get("sam@s.example", &format!("X-Loop: me@a.example\n{HELLO}")).len(), 1);
    assert_eq!(h.get("sam@s.example", "Subject: Lottery\n\nx\n").len(), 0);
    let told = h.get("bad@b.example", "Subject: x\n\nx\n");
    assert!(told.len() == 1 && told[0].contains("does not take mail"));
    assert_eq!(h.get("bad@b.example", "Subject: x\n\nx\n").len(), 0);
    assert!(h.get("new@n.example", "X-Spam-Score: -26\nSubject: x\n\nx\n")[0].contains("Checked: <new@n.example>"));
    assert_eq!(h.queue().len(), 0);
    let Reply::Log { lines, path, .. } = h.mailbox.run(Work::Log(None)).unwrap() else { panic!() };
    assert!(lines.len() == 6 && path.ends_with(".log"), "{lines:?}");

    let settings = Settings { allow_associates: true, ..Settings::default() };
    h.mailbox.run(Work::Save(settings)).unwrap();
    h.get("sam@s.example", "From: sam@s.example\nTo: me@a.example, Kim <kim@k.example>\n\nx\n");
    h.mailbox.learn("Friend@f.example").unwrap();
    h.mailbox.learn("friend@f.example").unwrap();
    let allowed = h.list(List::Allow);
    assert_eq!(allowed.len(), 4, "{allowed:?}");
    h.mailbox.run(Work::Save(Settings { allow_recipients: false, ..Settings::default() })).unwrap();
    h.mailbox.learn("other@f.example").unwrap();
    assert_eq!(h.list(List::Allow).len(), 4);
}

#[test]
fn if_exim_does_not_take_it_nothing_is_lost() {
    let h = House::new();
    h.get("sam@s.example", HELLO);
    let fail = h.dir.path().join("sent.fail");
    fs::write(&fail, "").unwrap();
    let file = h.queue()[0].file.clone();
    let process = |actions: &[Action], file: &str| match h
        .mailbox
        .run(Work::Process { actions: actions.to_vec(), files: vec![file.into()] })
        .unwrap()
    {
        Reply::Processed(p) => p,
        other => panic!("{other:?}"),
    };
    assert!(process(&[Action::Deliver], &file)[0].problem.is_some() && h.queue().len() == 1);
    h.mailbox.run(Work::SetList(List::Allow, vec!["from sam".into()])).unwrap();
    // Exim keeps this one, so it does not wait here.
    assert!(h.mailbox.receive("sam@s.example", "", HELLO.as_bytes()).is_err() && h.queue().len() == 1);
    fs::remove_file(fail).unwrap();
    let done = process(&[Action::Whitelist], &file);
    assert_eq!((done[0].files.len(), h.queue().len(), h.sent().len()), (1, 0, 1));
    for bad in ["../../settings.json", "x.msg", &file] {
        assert!(process(&[Action::Delete], bad)[0].problem.is_some(), "{bad}");
        assert!(h.mailbox.run(Work::Message(bad.into())).is_err());
    }
    for n in 0..3 {
        h.get("eve@e.example", &HELLO.replace("Hello", &n.to_string()).replace("sam@s", "eve@e"));
    }
    h.get("kim@k.example", &HELLO.replace("sam@s", "kim@k"));
    let eve = h.queue().into_iter().find(|w| w.from == "eve@e.example").unwrap().file;
    assert_eq!(process(&[Action::Blacklist], &eve)[0].files.len(), 3);
    assert_eq!((h.queue().len(), h.list(List::Block)), (1, vec!["from ^eve\\@e\\.example$".into()]));
}

#[test]
fn addresses_that_are_paths_have_no_place() {
    let home = Path::new("/home/x");
    for bad in ["../x@a.example", "a/b@a.example", ".@a.example", "x@../y", "x"] {
        assert!(Mailbox::new(home, bad, false, false).is_err(), "{bad}");
    }
    let dir = |a, main| Mailbox::new(home, a, main, false).unwrap().dir;
    assert_eq!(dir("me@a.example", false), Path::new("/home/x/etc/a.example/me/boxtrapper"));
    assert_eq!(dir("x@host.example", true), Path::new("/home/x/etc/boxtrapper"));
}

#[test]
fn old_messages_and_texts_of_the_owner() {
    let h = House::new();
    h.get("sam@s.example", HELLO);
    let path = h.mailbox.dir.join("queue").join(&h.queue()[0].file);
    let old = SystemTime::now() - Duration::from_secs(15 * 86400);
    File::options().write(true).open(path).unwrap().set_modified(old).unwrap();
    assert_eq!(h.queue().len(), 0);
    let text = "To: %email%\nSubject: verify#%msgid%\n\nPassword, please, %email%.\n";
    h.mailbox.run(Work::SetTemplate(Template::Verify, Some(text.into()))).unwrap();
    assert!(h.get("kim@k.example", HELLO)[0].contains("Password, please, kim@k.example."));
    h.mailbox.run(Work::SetTemplate(Template::Verify, None)).unwrap();
    assert_eq!(
        h.mailbox.run(Work::Template(Template::Verify)),
        Ok(Reply::Text(templates::default(Template::Verify).into()))
    );
    assert!(h.mailbox.run(Work::SetTemplate(Template::Verify, Some("x".into()))).is_err());
}
