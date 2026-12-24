//! Validation of every value that reaches the system. The broker never trusts
//! the web service, so these checks are repeated here even if callers did them.

pub fn username(name: &str) -> Result<(), String> {
    let b = name.as_bytes();
    if !(1..=16).contains(&b.len()) {
        return Err("A username must have 1 to 16 characters.".into());
    }
    if !b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()) {
        return Err("A username may contain only letters and numbers.".into());
    }
    if b[0].is_ascii_digit() {
        return Err("A username cannot begin with a number.".into());
    }
    if name.starts_with("test") {
        return Err("A username cannot begin with “test”.".into());
    }
    Ok(())
}

/// Lowercases and checks a host name. International names must be in punycode.
pub fn domain(name: &str) -> Result<String, String> {
    let name = name.to_ascii_lowercase();
    let labels: Vec<&str> = name.split('.').collect();
    let good = name.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
        && !labels.last().is_some_and(|l| l.bytes().all(|c| c.is_ascii_digit()));
    if good { Ok(name) } else { Err(format!("“{}” is not a valid domain name.", name.escape_debug())) }
}

pub fn password(p: &str) -> Result<(), String> {
    if p.len() < 5 || p.len() > 256 {
        return Err("A password must have 5 to 256 characters.".into());
    }
    if p.chars().any(char::is_control) {
        return Err("A password cannot contain control characters.".into());
    }
    Ok(())
}

pub fn package(name: &str) -> Result<(), String> {
    let good = (1..=64).contains(&name.len())
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-. ".contains(&c))
        && !name.starts_with(['.', ' '])
        && !name.ends_with(' ')
        && name != "extensions";
    if good { Ok(()) } else { Err("The package name is not valid.".into()) }
}

/// The name of a calendar or of its owner, which is also the name of a folder.
pub fn collection(name: &str) -> Result<(), String> {
    let bad = |c: char| c == '/' || c.is_control();
    if name.is_empty() || name.len() > 200 || name.starts_with('.') || name.chars().any(bad) {
        return Err(
            "A calendar can have a name of 1 to 200 letters, without a slash and without a dot in front.".into()
        );
    }
    Ok(())
}

pub fn token_name(name: &str) -> Result<(), String> {
    let good = (1..=50).contains(&name.len()) && name.bytes().all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c));
    if good { Ok(()) } else { Err("A token name may have up to 50 letters, numbers, dashes and underscores.".into()) }
}

/// Free text that is stored and shown again, never executed.
pub fn line(label: &str, text: &str, max: usize) -> Result<(), String> {
    if text.len() > max || text.chars().any(char::is_control) {
        return Err(format!("The {label} is too long or contains control characters."));
    }
    Ok(())
}

/// The first characters matter to programs that send messages: an option, a program, a file, a list.
pub fn email(text: &str) -> Result<(), String> {
    line("contact address", text, 254)?;
    let good = text.is_empty()
        || !text.starts_with(['-', '|', '/', ':'])
            && text.rsplit_once('@').is_some_and(|(l, d)| {
                !l.is_empty() && !l.contains([' ', '<', '>', '"', ',', ';']) && domain(d).is_ok()
            });
    if good { Ok(()) } else { Err("The contact email address is not valid.".into()) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames() {
        for good in ["bob", "a1", "abcdefghijklmnop"] {
            assert!(username(good).is_ok(), "{good}");
        }
        for bad in ["", "1bob", "tester", "Bob", "bob-x", "a b", "root;id", "-x", "abcdefghijklmnopq", "bób", "a\n"] {
            assert!(username(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn domains() {
        assert_eq!(domain("Example.COM").unwrap(), "example.com");
        for bad in ["localhost", "a..b", "-a.com", "a.com/../x", "a b.com", "1.2.3.4", "a.com\n", ".com", "a_b.com"] {
            assert!(domain(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn others() {
        assert!(password("hunter2\nroot:x").is_err());
        assert!(password("with:colon and ünïcode").is_ok());
        assert!(package("../../etc").is_err());
        assert!(package("Gold 10.GB").is_ok());
        assert!(email("a@example.com").is_ok());
        for bad in ["a@example.com\nBcc: x", "-oQ/tmp@example.com", "|id@example.com", "/etc/x@example.com"] {
            assert!(email(bad).is_err(), "{bad:?}");
        }
    }
}
