//! Names of packages: those of the distribution, and the documented ones that
//! tools for this kind of panel send.

use panelkeel_places::here;
use std::process::{Command, Stdio};
use std::sync::LazyLock;

/// A name of the distribution. It can never be an option of a program.
pub fn is_package(name: &str) -> bool {
    is_name(name, here().is_red_hat())
}

/// Red Hat's relatives have names such as “perl-JSON” and “mod_ssl”.
fn is_name(name: &str, red_hat: bool) -> bool {
    let plain = |b: u8| {
        b.is_ascii_lowercase()
            || b.is_ascii_digit()
            || b"+-.".contains(&b)
            || red_hat && (b.is_ascii_uppercase() || b == b'_')
    };
    (2..=128).contains(&name.len())
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name.bytes().all(plain)
        // apt reads these at the end of a name as “install” and “remove”.
        && !(name.ends_with('-') || name.ends_with('+') && !EXCEPT.contains(&name))
}

/// Real names that end like that. apt looks for a package of that name first.
const EXCEPT: &[&str] = &["g++", "libstdc++"];

/// The version and the rest of a name like `php8.3-fpm`.
pub fn php_part(name: &str) -> Option<(&str, &str)> {
    if here().is_red_hat() {
        let part = name.strip_prefix("php-")?;
        return OWN_PHP.as_deref().map(|v| (v, part));
    }
    let (version, rest) = name.strip_prefix("php")?.split_once('-')?;
    is_php_version(version).then_some((version, rest))
}

/// The version of PHP where the distribution has one, whose packages carry no number, such as `php-fpm`.
static OWN_PHP: LazyLock<Option<String>> = LazyLock::new(|| {
    // An installed one says it. Its number never changes within a version of the distribution.
    let out = Command::new("/usr/sbin/php-fpm").arg("-v").env_clear().stdin(Stdio::null()).output().ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let version = text.strip_prefix("PHP ")?.get(..3)?;
    is_php_version(version).then(|| version.to_owned())
});

/// The name of a part of a version.
pub fn php_name(version: &str, part: &str) -> String {
    // Another version than the only one keeps its number, and no source offers such a package.
    if here().is_red_hat() && OWN_PHP.as_deref() == Some(version) {
        return format!("php-{part}");
    }
    format!("php{version}-{part}")
}

/// The only version of PHP that this system can have.
pub fn only_php() -> Option<String> {
    if here().is_red_hat() { OWN_PHP.clone() } else { None }
}

/// Such as "8.3".
pub fn is_php_version(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 3 && bytes[0].is_ascii_digit() && bytes[1] == b'.' && bytes[2].is_ascii_digit()
}

/// What packages.sury.org offers for Debian and Ubuntu. Older ones cannot run next to the panel's settings.
pub fn from_the_source() -> &'static [&'static str] {
    if here().is_red_hat() { &[] } else { &["7.4", "8.0", "8.1", "8.2", "8.3", "8.4", "8.5"] }
}

/// What a version consists of at least: these, and the extensions that nearly every website needs.
pub fn php_version(version: &str) -> Vec<String> {
    let parts: &[&str] = if here().is_red_hat() {
        &["fpm", "cli", "mysqlnd", "gd", "mbstring", "xml", "pecl-zip"]
    } else {
        &["fpm", "cli", "mysql", "gd", "curl", "mbstring", "xml", "zip"]
    };
    parts.iter().map(|p| php_name(version, p)).collect()
}

/// The last one is that of Red Hat's relatives.
const OTHERS: &[(&str, &str, &str)] = &[
    ("ea-apache24", "apache2", "httpd"),
    ("ea-apache24-mod_security2", "libapache2-mod-security2", "mod_security"),
    ("ea-modsec2-rules-owasp-crs", "modsecurity-crs", "mod_security_crs"),
];

fn others() -> impl Iterator<Item = (&'static str, &'static str)> {
    OTHERS.iter().map(|(name, debian, red_hat)| (*name, if here().is_red_hat() { *red_hat } else { *debian }))
}

/// The packages behind a documented name. Another name is one of the distribution's already.
pub fn from_documented(name: &str) -> Result<Vec<String>, String> {
    let unknown = || format!("There is no package here for “{}”.", name.escape_debug());
    if !name.starts_with("ea-") {
        return if is_package(name) { Ok(vec![name.into()]) } else { Err(unknown()) };
    }
    if let Some((_, own)) = others().find(|(n, _)| *n == name) {
        return Ok(vec![own.to_string()]);
    }
    let rest = name.strip_prefix("ea-php").ok_or_else(unknown)?;
    let (digits, part) = rest.split_once('-').map_or((rest, None), |(d, p)| (d, Some(p)));
    if digits.len() != 2 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(unknown());
    }
    let version = format!("{}.{}", &digits[..1], &digits[1..]);
    let Some(part) = part else { return Ok(php_version(&version)) };
    let part = part.strip_prefix("php-").ok_or_else(unknown)?;
    let own = php_name(&version, if part == "mysqlnd" && !here().is_red_hat() { "mysql" } else { part });
    if is_package(&own) { Ok(vec![own]) } else { Err(unknown()) }
}

/// The documented name of a package of the web server or PHP, if it has one.
pub fn documented(name: &str) -> Option<String> {
    if let Some((documented, _)) = others().find(|(_, own)| *own == name) {
        return Some(documented.to_string());
    }
    let (version, part) = php_part(name)?;
    let package = format!("ea-php{}", version.replace('.', ""));
    Some(match part {
        // Every other part needs it, so it stands for the version.
        "common" => package,
        "mysql" => format!("{package}-php-mysqlnd"),
        part => format!("{package}-php-{part}"),
    })
}

/// PHP in the web server itself, and other ways to run programs there. All of them run as one
/// user for every website, so one account could read the files of all others.
pub fn runs_code_in_the_web_server(name: &str) -> bool {
    if here().is_red_hat() {
        let module = name.trim_start_matches("httpd-").trim_start_matches(|c: char| c != 'm');
        return name == "php"
            || ["mod_perl", "mod_passenger", "mod_fcgid", "mod_lua", "mod_wsgi", "mod_itk", "mod_php", "mod_suexec"]
                .iter()
                .any(|m| name.contains(m) || module.starts_with(m));
    }
    let Some(module) = name.strip_prefix("libapache2-mod-") else {
        return ["libapache2-mpm-itk", "apache2-suexec-pristine", "apache2-suexec-custom", "fcgiwrap"].contains(&name);
    };
    ["php", "perl", "python", "wsgi", "passenger", "ruby", "lua", "mono", "uwsgi", "dacs", "mapcache", "fcgid"]
        .iter()
        .any(|m| module.starts_with(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_never_an_option() {
        for good in ["php8.3-fpm", "g++", "libstdc++6", "0ad", "linux-image-6.8.0-45-generic"] {
            assert!(is_package(good), "{good}");
        }
        for bad in
            ["", "x", "-y", "--force", "Apache2", "a b", "a;b", "exim4-", "nginx+", "a/b", "a=1", "a*", "ä1", "a\nb"]
        {
            assert!(!is_package(bad), "{bad}");
        }
    }

    #[test]
    fn documented_names_lead_there_and_back() {
        let to = |n: &str| from_documented(n);
        assert_eq!(to("ea-php83-php-gd").unwrap(), ["php8.3-gd"]);
        assert_eq!(to("ea-php83-php-mysqlnd").unwrap(), ["php8.3-mysql"]);
        assert_eq!(to("ea-php84").unwrap()[0], "php8.4-fpm");
        assert_eq!(to("htop").unwrap(), ["htop"]);
        for bad in ["ea-php8", "ea-phpxx", "ea-php83-gd", "ea-nginx", "ea-php83-php-", "ea-php83-php-A;b", "ea-", "-x"]
        {
            assert!(to(bad).is_err(), "{bad}");
        }
        for own in ["php8.3-gd", "php7.4-mysql", "apache2", "modsecurity-crs"] {
            assert_eq!(to(&documented(own).unwrap()).unwrap(), [own]);
        }
        assert_eq!(documented("php8.3-common").unwrap(), "ea-php83");
        assert_eq!((documented("php-fpm"), documented("htop"), documented("php8.3")), (None, None, None));
    }

    #[test]
    fn code_stays_out_of_the_web_server() {
        for bad in ["libapache2-mod-php8.3", "libapache2-mod-wsgi-py3", "libapache2-mpm-itk"] {
            assert!(runs_code_in_the_web_server(bad), "{bad}");
        }
        assert!(!runs_code_in_the_web_server("libapache2-mod-security2") && !runs_code_in_the_web_server("php8.3-fpm"));
    }
}
