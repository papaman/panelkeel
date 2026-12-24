//! One request for the broker: to a provider that confirms who somebody is, or
//! to a program that a customer's menu links to.

use crate::{lookup, rules::short};
use panelkeel_proto::watch::{Own, Web};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::process::{Command, Stdio};

/// Shorter than the broker waits.
const SECONDS: u32 = 10;
const MOST: u64 = 256 * 1024;

struct Place {
    https: bool,
    host: String,
    port: u16,
}

/// Only what has one meaning. An address inside the URL is not a name to look up.
fn place(url: &str) -> Result<Place, String> {
    let wrong = || "This is not an address of a web page.".to_owned();
    // These could end the line in curl's configuration.
    if !url.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\') {
        return Err(wrong());
    }
    let (https, rest) = match (url.strip_prefix("https://"), url.strip_prefix("http://")) {
        (Some(rest), _) => (true, rest),
        (_, Some(rest)) => (false, rest),
        _ => return Err(wrong()),
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let (host, port) = match host.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, port.parse().map_err(|_| wrong())?),
        _ => (host, if https { 443 } else { 80 }),
    };
    let name = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_';
    let six = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).is_some_and(|h| h.parse::<IpAddr>().is_ok());
    if host.is_empty() || !(six || host.bytes().all(name)) {
        return Err(wrong());
    }
    Ok(Place { https, host: host.to_ascii_lowercase(), port })
}

/// Where to connect to, so that nobody can lead this program into a private network.
fn target(place: &Place, own: &[Own], servers: &[IpAddr]) -> Result<IpAddr, String> {
    let found = match place.host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        // curl would read these as numbers of an address.
        Err(_) if place.host.rsplit('.').find(|l| !l.is_empty()).is_none_or(|l| l.as_bytes()[0].is_ascii_digit()) => {
            return Err("This is not an address of a web page.".into());
        }
        Err(_) => lookup::addresses(&place.host, servers).map_err(|e| format!("{} was not found: {e}", place.host))?,
    };
    // Behind other ports of this server are its own services.
    let mine = |ip: &IpAddr| own.iter().any(|o| o.public == ip.to_canonical() || o.local == ip.to_canonical());
    let allowed = |ip: &IpAddr| !mine(ip) || [80, 443].contains(&place.port);
    found
        .into_iter()
        .filter(allowed)
        .find_map(|ip| lookup::reachable(ip, own))
        .ok_or_else(|| format!("{} is not at a public address.", place.host))
}

fn encoded(text: &str) -> String {
    let safe = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
    text.bytes().map(|b| if safe(b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

/// Everything for curl. It goes to its standard input, because an argument is visible to others.
fn configuration(ask: &Web, servers: &[IpAddr]) -> Result<String, String> {
    let place = place(&ask.url)?;
    if ask.only.is_none() && !place.https {
        return Err("The address must begin with https://.".into());
    }
    let mut text = format!(
        "url = \"{}\"\nproto = \"=http,https\"\nmax-redirs = 0\ngloboff\nsilent\nshow-error\nmax-time = {SECONDS}\n\
         max-filesize = {MOST}\nuser-agent = \"PanelKeel\"\nheader = \"Accept: application/json\"\n\
         write-out = \"\\n%{{http_code}}\"\n",
        ask.url
    );
    if let Some(own) = &ask.only {
        let ip = target(&place, own, servers)?;
        let ip = if ip.is_ipv6() { format!("[{ip}]") } else { ip.to_string() };
        // A proxy would look the name up again.
        text += &format!("noproxy = \"*\"\nconnect-to = \"::{ip}:{}\"\n", place.port);
    }
    if let Some((name, password)) = &ask.basic {
        // RFC 6749 wants both encoded, which also keeps them on one line.
        text += &format!("user = \"{}:{}\"\n", encoded(name), encoded(&password.0));
    }
    if let Some(form) = &ask.form {
        let pairs: Vec<_> = form.iter().map(|(n, v)| format!("{}={}", encoded(n), encoded(&v.0))).collect();
        text += &format!("data-raw = \"{}\"\n", pairs.join("&"));
    }
    Ok(text)
}

pub fn ask(ask: &Web, servers: &[IpAddr]) -> Result<(u16, String), String> {
    let configuration = configuration(ask, servers)?;
    let mut child = Command::new("/usr/bin/curl")
        .args(["-q", "--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("curl does not start: {e}"))?;
    if let Some(mut to) = child.stdin.take() {
        to.write_all(configuration.as_bytes()).map_err(|e| e.to_string())?;
    }
    let mut body = vec![];
    if let Some(out) = child.stdout.take() {
        out.take(MOST + 16).read_to_end(&mut body).map_err(|e| e.to_string())?;
    }
    if body.len() as u64 > MOST + 8 {
        let _ = child.kill();
        let _ = child.wait();
        return Err("The answer is too large.".into());
    }
    let end = child.wait_with_output().map_err(|e| e.to_string())?;
    if !end.status.success() {
        return Err(short(&String::from_utf8_lossy(&end.stderr)));
    }
    let text = String::from_utf8(body).map_err(|_| "The answer is not text.")?;
    let (text, status) = text.rsplit_once('\n').ok_or("There was no answer.")?;
    Ok((status.parse().map_err(|_| "There was no answer.")?, text.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use panelkeel_proto::Secret;

    fn web(url: &str, only: Option<Vec<Own>>) -> Web {
        Web { url: url.into(), form: None, basic: None, only }
    }

    #[test]
    fn nothing_gets_out_of_its_line() {
        for bad in [
            "https://a.example/\"\noutput = \"/tmp/x",
            "https://a.example/\\",
            "https://a.example/ b",
            "file:///etc/passwd",
            "https://",
            "https://user@a.example/",
            "https://a.example:99999/",
            "https://[a]/",
        ] {
            assert!(configuration(&web(bad, None), &[]).is_err(), "{bad}");
        }
        let ask = Web {
            form: Some(vec![("code".into(), Secret("a\"\nurl = \"b&c".into()))]),
            basic: Some(("me:x".into(), Secret("pass\\\"".into()))),
            ..web("https://a.example/token", None)
        };
        let text = configuration(&ask, &[]).unwrap();
        assert!(text.contains("data-raw = \"code=a%22%0Aurl%20%3D%20%22b%26c\"\n"), "{text}");
        assert!(text.contains("user = \"me%3Ax:pass%5C%22\"\n"), "{text}");
    }

    #[test]
    fn a_link_leads_to_no_private_network() {
        let here: IpAddr = "10.0.0.5".parse().unwrap();
        let own = || Some(vec![Own { public: "198.51.100.7".parse().unwrap(), local: here }]);
        for bad in [
            "http://127.0.0.1/",
            "http://10.0.0.8/",
            "http://10.0.0.5:3306/",
            "http://198.51.100.7:2087/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://169.254.169.254/latest",
            "http://2130706433/",
            "http://127.1/",
            "http://0x7f.0.0.0x1/",
        ] {
            assert!(configuration(&web(bad, own()), &[]).is_err(), "{bad}");
        }
        let text = configuration(&web("https://198.51.100.7/billing", own()), &[]).unwrap();
        assert!(text.contains("connect-to = \"::10.0.0.5:443\"\n"), "{text}");
        let text = configuration(&web("http://8.8.8.8:8080/", own()), &[]).unwrap();
        assert!(text.contains("connect-to = \"::8.8.8.8:8080\"\n"), "{text}");
        assert!(configuration(&web("http://8.8.8.8/", None), &[]).unwrap_err().contains("https://"));
    }
}
