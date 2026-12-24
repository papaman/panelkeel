use panelkeel_runner::{Done, Job, Stopped, User, run, trusted, trusted_program};
use std::path::Path;
use std::time::{Duration, Instant};

fn job(text: &str) -> Job {
    Job {
        program: "/bin/sh".into(),
        args: vec!["-c".into(), text.into()],
        env: [("PATH".into(), "/usr/bin:/bin".into())].into(),
        folder: "/".into(),
        user: None,
        time_limit: Duration::from_secs(10),
        most_output: 1000,
    }
}

fn text(done: &Done) -> String {
    String::from_utf8_lossy(&done.output).into_owned()
}

#[test]
fn input_output_and_a_clean_environment() {
    let done = run(&job("cat; echo wrong >&2; env | grep -c CARGO; exit 3"), b"hello\n").unwrap();
    assert_eq!((text(&done).as_str(), done.code, done.stopped), ("hello\n0\n", Some(3), None));
    assert_eq!(done.errors, b"wrong\n");
    // Input, output, errors and the folder that `ls` reads.
    assert_eq!(text(&run(&job("ls /proc/self/fd | wc -l"), b"").unwrap()).trim(), "4");
}

#[test]
fn programs_are_stopped_with_everything_they_started() {
    let began = Instant::now();
    let slow = Job { time_limit: Duration::from_millis(200), ..job("echo begun; sleep 30 & sleep 30") };
    let done = run(&slow, b"").unwrap();
    assert_eq!((text(&done).as_str(), done.code, done.stopped), ("begun\n", None, Some(Stopped::TimeLimit)));
    let done = run(&job("while :; do echo more; done"), b"").unwrap();
    assert_eq!((done.output.len(), done.stopped), (1000, Some(Stopped::TooMuchOutput)));
    // Something left in the background keeps the output open, and is not waited for.
    let done = run(&job("sleep 5 & echo done"), b"").unwrap();
    assert_eq!((text(&done).as_str(), done.code, done.stopped), ("done\n", Some(0), None));
    assert!(began.elapsed() < Duration::from_secs(4));
}

#[test]
fn only_files_that_root_alone_can_change() {
    let shell = trusted_program(Path::new("/bin/../bin/sh")).unwrap();
    assert_eq!(shell, Path::new("/bin/sh").canonicalize().unwrap());
    trusted_program(Path::new("/etc/passwd")).unwrap_err();
    trusted_program(Path::new("/etc")).unwrap_err();
    trusted(Path::new("etc/passwd")).unwrap_err();
    // Everybody can write to /tmp, so even root's files there can be swapped.
    let dir = tempfile::tempdir().unwrap();
    let (script, link) = (dir.path().join("script"), dir.path().join("link"));
    std::fs::copy("/bin/sh", &script).unwrap();
    std::os::unix::fs::symlink("/bin/sh", &link).unwrap();
    for path in [script, link] {
        assert!(run(&Job { program: path, ..job("") }, b"").is_err());
    }
}

#[test]
fn accounts_get_their_own_rights_only() {
    for (uid, gid) in [(0, 1500), (33, 33), (1500, 0)] {
        assert!(run(&Job { user: Some(User { uid, gid }), ..job("true") }, b"").is_err());
    }
    // Changing the user needs root.
    if rustix::process::geteuid().is_root() {
        let done = run(&Job { user: Some(User { uid: 1500, gid: 1501 }), ..job("id -u; id -G") }, b"").unwrap();
        assert_eq!(text(&done), "1500\n1501\n");
    }
}
