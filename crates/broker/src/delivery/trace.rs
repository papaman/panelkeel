//! Reads what `exim4 -bt` says about the way of an address.

use super::Router;
use crate::{internal, reject};
use panelkeel_proto::Failure;
use panelkeel_proto::delivery::{Place, Step};

pub fn trace(address: &str, private: &dyn Fn(&str) -> bool, router: Router) -> Result<Step, Failure> {
    let mut root = Step { address: address.into(), to: vec![] };
    if private(address) {
        root.to.push(Place::Private);
        return Ok(root);
    }
    let text = router(address).map_err(internal("ask the mail server for the way of this address"))?;
    read(&text, &mut root);
    if root.to.is_empty() {
        return reject("The mail server says nothing about this address.");
    }
    hide(&mut root, private);
    Ok(root)
}

/// The owner of an address alone knows how its mail goes on.
fn hide(step: &mut Step, private: &dyn Fn(&str) -> bool) {
    for place in &mut step.to {
        let Place::Address(next) = place else { continue };
        if private(&next.address) {
            next.to = vec![Place::Private];
        } else {
            hide(next, private);
        }
    }
}

/// The step of an address below `step`, which is made if it is not there. `way` begins with the next one.
fn step<'a>(step: &'a mut Step, way: &[&str]) -> &'a mut Step {
    let Some((next, rest)) = way.split_first() else { return step };
    let known = |p: &Place| matches!(p, Place::Address(s) if s.address.eq_ignore_ascii_case(next));
    let at = step.to.iter().position(known).unwrap_or_else(|| {
        step.to.push(Place::Address(Step { address: (*next).to_owned(), to: vec![] }));
        step.to.len() - 1
    });
    match &mut step.to[at] {
        Place::Address(s) => self::step(s, rest),
        _ => unreachable!("it was found or made as an address"),
    }
}

/// Exim names one end after the other, each with the addresses that led to it.
fn read(text: &str, root: &mut Step) {
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.starts_with(' ') || line.is_empty() {
            continue;
        }
        let (last, mut end) = if let Some((address, program)) = line.split_once(" -> ") {
            let target = match program.strip_prefix('|') {
                Some(command) => Place::Command(command.to_owned()),
                None => Place::File(program.to_owned()),
            };
            (address, Some(target))
        } else if let Some(address) = line.strip_prefix("mail to ").and_then(|l| l.strip_suffix(" is discarded")) {
            (address, Some(Place::Discarded))
        } else if let Some((address, why)) = line.split_once(" is undeliverable: ") {
            (address, Some(Place::Refused(why.to_owned())))
        } else if let Some((address, why)) = line.split_once(" cannot be resolved at this time: ") {
            (address, Some(Place::Unknown(why.to_owned())))
        } else {
            (line, None)
        };
        let mut way = vec![last];
        let mut servers = vec![];
        while let Some(more) = lines.next_if(|l| l.starts_with(' ')) {
            let more = more.trim();
            if let Some(parent) = more.strip_prefix("<-- ") {
                way.push(parent);
            } else if more.starts_with("router = ") && end.is_none() {
                let transport = more.rsplit_once("transport = ").map_or("", |(_, t)| t);
                end = Some(match transport {
                    "remote_smtp" => Place::Servers(vec![]),
                    "mailbox" => Place::Mailbox(last.to_owned()),
                    // The mail of system users.
                    "system_mail" => Place::File(format!("/var/mail/{}", last.split('@').next().unwrap_or_default())),
                    other => Place::Unknown(format!("The transport is “{other}”.")),
                });
            } else if let Some(host) = more.strip_prefix("host ") {
                let words: Vec<_> = host.split_whitespace().collect();
                let ip = words.iter().find_map(|w| w.strip_prefix('[')?.strip_suffix(']')).unwrap_or_default();
                let priority = words.iter().find_map(|w| w.strip_prefix("MX=")?.parse().ok());
                servers.push((words.first().map_or("", |w| w).to_owned(), ip.to_owned(), priority));
            }
        }
        if let Some(Place::Servers(all)) = &mut end {
            *all = servers;
        }
        way.reverse();
        // An address that leads to itself keeps a copy: that is not a step of its own.
        way.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
        let from_root =
            way.iter().position(|a| a.eq_ignore_ascii_case(&root.address)).map_or(&way[..], |i| &way[i + 1..]);
        step(root, from_root).to.extend(end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use panelkeel_proto::delivery::address;

    const TEXT: &str = "gone@one.example is undeliverable: Moved away
    <-- ch@two.example
prog@one.example -> |/home/one/public_html/x
  transport = address_pipe
two@vm
    <-- ch@two.example
    <-- ch@two.example
  router = main_mailbox, transport = mailbox
self@far.example
    <-- ann@two.example
    <-- ann@two.example
    <-- ch@two.example
  router = elsewhere, transport = remote_smtp
  host mx1.far.example [192.0.2.1]    MX=10
  host mx2.far.example [2001:db8::2]  MX=20
ann@two.example
    <-- ann@two.example
    <-- ch@two.example
  router = mailbox, transport = mailbox
";

    fn to(address: &str, to: Vec<Place>) -> Place {
        Place::Address(Step { address: address.into(), to })
    }

    #[test]
    fn the_ends_become_a_tree() {
        let router = || -> Router { Box::new(|_| Ok(TEXT.into())) };
        let all = trace("ch@two.example", &|_| false, router()).unwrap();
        let servers = vec![
            ("mx1.far.example".into(), "192.0.2.1".into(), Some(10)),
            ("mx2.far.example".into(), "2001:db8::2".into(), Some(20)),
        ];
        let mailbox = |a: &str| Place::Mailbox(a.into());
        let ann = || vec![to("self@far.example", vec![Place::Servers(servers.clone())]), mailbox("ann@two.example")];
        assert_eq!(
            all.to,
            [
                to("gone@one.example", vec![Place::Refused("Moved away".into())]),
                to("prog@one.example", vec![Place::Command("/home/one/public_html/x".into())]),
                to("two@vm", vec![mailbox("two@vm")]),
                to("ann@two.example", ann()),
            ]
        );
        // For the owner of two.example alone.
        let mine = trace("ch@two.example", &|a| a.ends_with("@one.example"), router()).unwrap();
        assert_eq!(mine.to[0], to("gone@one.example", vec![Place::Private]));
        assert_eq!(mine.to[3], to("ann@two.example", ann()));
        let foreign = trace("ann@two.example", &|_| true, Box::new(|_| panic!("asked"))).unwrap();
        assert_eq!(foreign.to, [Place::Private]);
    }

    #[test]
    fn simple_answers() {
        let one =
            |text: &'static str| trace("a@b.example", &|_| false, Box::new(move |_| Ok(text.into()))).map(|s| s.to);
        assert_eq!(one("mail to a@b.example is discarded\n").unwrap(), [Place::Discarded]);
        assert_eq!(
            one("a@b.example is undeliverable: Unknown address\n").unwrap(),
            [Place::Refused("Unknown address".into())]
        );
        let later = "a@b.example cannot be resolved at this time: host lookup did not complete\n";
        assert_eq!(one(later).unwrap(), [Place::Unknown("host lookup did not complete".into())]);
        assert!(one("").is_err());
    }

    #[test]
    fn only_an_address_is_asked_for() {
        assert_eq!(address(" a+b@c.example ").unwrap(), "a+b@c.example");
        for bad in [
            "",
            "a",
            "@b.example",
            "-bP@b.example",
            "a@-b",
            "a b@c.example",
            "a\n@b.example",
            "a@b.example\n-x",
            "|x@b",
            "a@b,c",
        ] {
            assert!(address(bad).is_err(), "{bad}");
        }
    }
}
